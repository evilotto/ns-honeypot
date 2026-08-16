ns_log notice "Loading honeypot"
namespace eval ::honey {
    set expired EXPIRED
    set loglvl notice

    # calculate the delay until the head of the queue should be sent
    proc nexttime {eq} {
        if {[llength $eq] == 0} {
            return 0
        } else {
            set now [clock millis]
            set tm [lindex $eq 0 0]
            set diff [expr {$tm - $now}]
            if {$diff > 0} {
                # return time as sec:usec
                return [expr {$diff/1000}]:[expr {$diff % 1000}]000
            } else {
                return $::honey::expired
            }
        }
    }

    proc quitems {eq items} {
        return [lsort -index 0 [concat $eq $items]]
    }

    # add new items from the event nsv to the local event queue
    # return the modified queue
    proc addnew {eq} {
        ns_log $::honey::loglvl "adding new queue item"
        set nev [nsv_set -reset honey event {}]
        ns_log $::honey::loglvl "adding [llength $nev] new item"
        # keep queue sorted
        return [quitems $eq $nev]
    }

    # remove the item from the front of the local event queue and
    # deliver it.
    # return the modified queue
    proc sendhead {eq} {
        set chunk [ns_config honeypot chunk 0]
        ns_log $::honey::loglvl "timed out, sending head event"
        set eq [lassign $eq evt]
        lassign $evt tm chan data ofs
        try {
            if {$chunk} {
                set chunkdata [string range $data $ofs [incr ofs $chunk]-1]
                ns_connchan write $chan $chunkdata
                if {[string length $chunkdata] == $chunk} {
                    # re-queue
                    set newtime [expr {[clock millis]+1000}]
                    set eq [quitems $eq [list [list $newtime $chan $data $ofs]]]
                } else {
                    ns_connchan close $chan
                }
            } else {
                ns_connchan write $chan $data
                ns_connchan close $chan
            }
        } on error e {
            # in case the channel was closed first
            ns_connchan close $chan
        }
        return $eq
    }

    # wait on the condition variable until timeout, indicating the 
    # item at the head is ready to go, or signalled, indicating there
    # is new data to be added to the queue.
    proc evloop {} {
        set eq {}
        set cond [nsv_get honey cond]
        set mux [nsv_get honey mux]
        while 1 {
            set timeout [nexttime $eq]
            ns_log $::honey::loglvl "evloop waiting, timeout is $timeout"
            if {$timeout == $::honey::expired} {
                set sig 0 ;# immediately timed out
            } else {
                # wait for timeout or to be signalled that there
                # is a new event to be queued
                set sig [ns_cond wait $cond $mux $timeout]
            }
            if {$sig} {
                # add new event(s) to queue
                set eq [addnew $eq]
            }  else {
                # timed out - send head data
                # send the first item from the send queue
                set eq [sendhead $eq]
            }
            ns_log $::honey::loglvl "queue length is [llength $eq]"
        }
    }

    proc mkresponse {data} {
        set response ""
        switch [ns_conn status] {
            200 { append response "HTTP/1.1 200 OK\n" }
            302 { append response "HTTP/1.1 302 Found\n" }
            500 -
            *   { append response "HTTP/1.1 500 Internal Server Error\n" }
        }
        set headers [ns_conn outputheaders]
        foreach {h v} [ns_set array $headers] {
            append response "$h: $v\n"
        }
        append response "Content-length: [string length $data]\n\n"
        append response $data
        return $response
    }

    proc deliver {delay data} {
        set delivertime [expr {$delay + [clock millis]}]
        set chan [ns_connchan detach]
        set response [mkresponse $data]
        nsv_lappend honey event [list $delivertime $chan $response 0]
        ns_cond signal [nsv_get honey cond]
    }

    proc redirect {url} {
        ns_conn status 302
        ns_set update [ns_conn outputheaders] Location $url
    }

    proc type {ctype} {
        ns_set update [ns_conn outputheaders] content-type $ctype
    }

    proc evalhp {hpfile} {
        try {
            ns_set put [ns_conn outputheaders] content-type text/html
            ns_conn status 200
            set data [ns_adp_parse -file $hpfile]
        } on error e {
            set data "Internal server error"
            ns_conn status 500
        }
        return $data
    }

    proc filter {when} {
        set hproot [ns_config honeypot root [ns_pagepath]]
        set maxdelay [ns_config honeypot maxdelay 20000]
        set mindelay [ns_config honeypot mindelay 3000]
        set randrange [expr {$maxdelay - $mindelay}]

        set url [ns_conn url]
        if {[string match */ $url]} {
            append url index
        }
        set hpfile "${hproot}${url}.hp"
        ns_log $::honey::loglvl "honeypot: checking for absolute $hpfile"
        if {[file exists $hpfile]} {
            set data [evalhp $hpfile]
            set delay [expr {[ns_rand $randrange]+$mindelay}]
            ns_log $::honey::loglvl "Waiting ${delay}ms to deliver"
            ::honey::deliver $delay $data
            return filter_return
        }
        return filter_ok
    }
}

if {![nsv_exists honey init]} {
    nsv_set honey init 1
    nsv_set honey cond [ns_cond create]
    nsv_set honey mux [ns_mutex create]
    nsv_set honey event {}
    nsv_set honey thread [ns_thread create -detached -name honey ::honey::evloop]

    ns_register_filter -first preauth GET /* ::honey::filter
    ns_register_filter -first preauth HEAD /* ::honey::filter
    ns_register_filter -first preauth POST /* ::honey::filter
}

