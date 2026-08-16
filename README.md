# ns-honeypot
A handler to serve fake data slowly to discourage scrapers, while
letting the rest of the server continue operating.

Inspired by https://github.com/andreaskasper/http-honeypot

This handler looks for particular known urls that are commonly
scanned for and returns a real-looking but bogus response after
a delay.  The delay is accomplished by handing the connection channel
over to a separate that delivers in an event-loop like manner.

## Installation

1. Copy `lib/zz-honeypot.tcl` to the server tcl library.  The name is `zz-honeypot` because library files are usually loaded in glob order, and the filter wants to be at the front of the line so it can grab things before they hit the rest of the server.
2. Copy `honeypot/*` to the honeypot root directory. This defaults to the server pagedir, but is recommended to be changed.
3. Add the configuration block to the `nsd-config.tcl` file.
3. Restart the server.

## Configuration
```
ns_section honeypot {
    ns_param root ${home}/pages  ;# defaults to the server pagedir
    ns_param maxdelay 20000      ;# default max 20 second delay before sending
    ns_param mindelay 3000       ;# default min 3 second delay before sending
}
```

## Example

The docker-compose file in `dockerfiles` starts up a local naviserver on port 8080
configured with the honeypot.

`curl -i http://localhost:8080/wp-login.php` to see the result.

# Theory of Operation

The installed filter looks at every incoming request and checks if a
a honeypot handler exists for it.  Honeypot handlers are just the url path
with a `.hp` file extension.  So for example `wp-admin.php` is handled by `wp-admin.php.hp`.  A bare directory is handled by `index.hp`.
The honeypot handlers are ordinary adp files.  They can do anything any
adp file can do, except actually writing directly to the connection.
So for example, a random encrypted password could be put into a `.htpasswd.hp` 
handler.
 
After the adp parsing is complete, the resulting response data is transferred to
a separate "honeypot-deliver" thread and the socket is detached from the handler thread, allowing the handler thread to complete normally and be available for real connections.
Since the separate thread is mostly sleeping, it can easily handle long delays on dozens of simultaneous connections without blocking real conn threads.

# Future improvements

Gaps where the [original project](https://github.com/andreaskasper/http-honeypot) does significantly more:
* The original traps 85+ different known attacks.  This implementation only handles a few currently, but more can easily be added in.
* The original handles Log4Shell header detection which can't be done only by url matching.
* The original project does extensive logging and reporting, including to AbuseIPDB.
* match a suffix in any directory, e.g., `**/.env`

