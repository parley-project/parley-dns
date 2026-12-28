# Changelog

## parley-dns 2.0.0 (unreleased)

### Changed (2026-12-28: a custom domain list's settings)
- A domain list of a deployment's own (`parley.dns.domainList`) gets its settings from the server's own settings file.

### Removed (2026-12-28: settings that did nothing)
- `parley.dns.tcpTimeout` and `DnsServer.PROP_TCP_TIMEOUT`: it was never read.
- `parley.dns.masterZone` in a settings file no longer logs that it is unused. It is still ignored without a warning,
  because `parley-servers-setup` writes it.

### Removed (2026-12-28: `parley.dns.fileSource`)
- `parley.dns.fileSource` and its `parley.dns.fileSource.<key>` connection settings are gone, with
  `DnsFiles.factory` and `DnsServer.getFileSourceFactory()`. To keep the server's files on another file system, name
  it in the data store (`parley.dns.dataStore`), a `filesource:` URL. A file setting that is an absolute path is on
  this machine. A server that still has the old setting logs a warning.

### Fixed (2026-12-28: every DNS setting has a descriptor)
- Resolver settings (`parley.dns.resolvers`, `parley.dns.dnssecValidation`, the cache settings and the others) in a
  config file or an environment variable had no effect: they have descriptors now, so `loadSettings()` gives them to the
  resolver. The same descriptors cover the TCP thread count, the read timeout, TSIG keys, the UDP dump file and the
  domain list's file and key.

### Changed (2026-12-28: a DNS server reads no default settings file)
- `DnsServer` reads no default settings file. A start reads no file: `loadSettings()` reads the one `parley.dns.configFile` names. A server that relied on `parley-dns.properties` in the settings folder has to name it.
- The command-line DNS server calls `loadSettings` before it starts.

### Added (2026-12-25: DNS records handed over by other servers)

- **`DnsServer.getAdminRequestConsumer()`** (parley-net's admin requests) takes the label `dns.record`: lines of
  `name:`, `type:`, `value:`, and optionally `ttl:` and `domain:`. Without a domain the record goes into the default
  records. A record already there counts as done; another value at the same name and type is refused. A server that
  gets zones from a primary takes none.
- A record for every domain (no `domain:` line) also goes into the listed domains that don't use the default records.

### Changed (2026-12-24: the system's domains and the default records)

- **The domains served are the user registry's** when the server has one; `parley.dns.domainList.file` is then not used.
- **No primary domain.** `parley.dns.masterZone` is ignored and can be removed; `DnsServer.getDefaultZone()` is gone.
  A removed zone file now stops being served, whichever it is.
- **DMARC report authorizations** are answered by the zone of the report address's domain.
- **The default records file** (`parley.dns.sharedZone`, default `shared.zone` in the data store) is made at start when
  it is missing and nothing shows there was one.
- **"Use default records"** can be switched per domain on the web page.

### Added (2026-12-23: a DNS server has a web page for its records)

- **`DnsServer.getWebInterface()`** (parley-net's `WebInterface`): the zones and their records, the shared zone, and a
  new zone that inherits it. A web application such as parley-server-admin shows it.
- A record changed there is applied as a dynamic update is (journaled, the serial raised, secondaries told), without a
  TSIG key: the host has decided who may make it, and the user's name is in the journal and the log.
- The shared zone's file and a new zone's file are written by the server.
- **New dependency: parley-json-api**, with parley-json at run time.

### Changed (2026-12-23: a DNS server keeps its files in its data store)

- **`DnsServer` doesn't start without a data store** (`parley.dns.dataStore`). An
  administration tool gives it one; a server run on its own must be told.
- **Relative paths are in the data store**, no longer in the working folder: the DNS folder, zone folder, DNSSEC key
  folder, shared zone, domain list file and UDP dump file. Full paths and `filesource:` URLs are used as written.
- **`parley.dns.dnsDir` defaults to the data store**, no longer `/data/services/dns/config`.

### Changed (2026-12-23: `DnsServer` is a framework server)

- **`DnsServer` extends parley-net's `ParleyServer`** (it extended `DnsBaseClass`). It is the TCP server itself, in
  place of the one `TCPProsessor` made; `TCPProsessor` holds only what serves one connection. Its static methods and
  `getTCPProsessors` are gone. It describes its settings, takes them with `applySettings`, reports its ports, and is
  listed in `META-INF/services` so an administration tool finds it.
- `initServer()` no longer opens the TCP port: `start` or `startAndWait` does. `stopAndWait` still works.
- TCP settings are the server's now (`parley.dns.allowedClients`...); `parley.dns.tcp.allowedClients`,
  `writeTimeout`, `keepAlive` and `reuseAddress` are still read.
- The same `DnsServer` object can be started again after it stopped.

### Changed (2026-12-18: PrivateKeys is in parley-net)

- **`PrivateKeys` comes from parley-net** (`us.bringardner.parley.net.security`); DNSSEC's curve lookup uses it from there.

### Changed (2026-12-02: a number alone in the settings DNS keeps in seconds)

- **`maxNegativeTtl`, `tsigFudge` and `dnssecValidity` read a number alone as seconds**, as 1.x did, so `10800` is 3
  hours again (it was read as 10800 ms, which is 11 seconds). A unit is still read as written (`3h`, `5m`, `14d`). Every
  other time here is milliseconds when it has no unit.

### Changed (2026-11-29: the root servers come with the resolver)

- **The resolver starts from IANA's root server list, which is in the jar** (`root.hints` beside `Resolver`). Until now
  it had no starting servers unless the DNS directory had a `root.hints` (the documentation said otherwise), so
  iterative resolution found nothing without one. A `root.hints` in `parley.dns.dnsDir` (`hostname=IPv4[,IPv6,operator]`
  lines) still replaces the list, and a `root.hints` with no servers in it means no root servers (the resolver then
  answers only from its cache and the zones it serves). The jar's copy is IANA's list of 2026-11-29 (https://www.iana.org/domains/root/servers).

### Changed (2026-11-27: logging through System.Logger)

- Logging levels come only from configuration (`parley.log.level[.name]`, or the logging backend's own). `Message.debugOn()`
  and `Message.debugOff()` are removed, because they set one object's level. NsLookup's `d2` still prints more of the
  answers; use `-Dparley.log.level=DEBUG` for the debug log. `DnsServer` no longer applies a log level setting when
  it reads its settings file (the level is read each time). Tests have parley-logging's test jar.

### Added (2026-11-26: catalog zones)

- **Catalog zones (RFC 9432)**: `parley.dns.catalogZone`. A primary makes a catalog zone from the zones it serves
  (its serial goes up when a zone is added or removed, and the secondaries get a NOTIFY for it); a secondary
  (with `parley.dns.primaryAddress`) keeps every zone the catalog lists, besides `parley.dns.secondaryZones`. A zone the
  catalog drops stops being served and its file is renamed `<zone>.txt.removed`; a broken or empty catalog changes nothing.
  `DnsServer.setCatalogZone`, a `SecondaryZones` that can hold a catalog, new class `CatalogZone`. See the README ("Catalog zones").

### Added (2026-11-22: secondary zones)

- **A server can be a secondary** for zones kept at a primary: `parley.dns.secondaryZones`,
  `parley.dns.primaryAddress` and `parley.dns.primaryTsigKey`. It transfers each zone (AXFR over TCP, TSIG signed
  when a key is set) at start, on the primary's NOTIFY and as the SOA's refresh time says, stores it as a zone file in
  `parley.dns.zoneDir`, answers SERVFAIL for a zone not yet transferred or expired, and REFUSES an UPDATE of it. NOTIFY
  from anyone but the primary is REFUSED (NOTAUTH for another zone); a server with no secondary zones answers NOTIMP as
  before. New classes `SecondaryZones` and `ZoneTransferClient`. See the README ("Secondary zones").

### Changed (2026-11-10: logging through System.Logger, To-Do 19.5)

- **Logging through `System.Logger`** (parley-core): `Message.clone` copies the level
  (`setLogLevel`) instead of the logger; reading a properties file calls
  `BaseObject.refreshLogLevels()`; `NsLookup.setOut` no longer redirects the log (the application's
  `System.Logger` decides where it goes). The tests use parley-logging (test scope only).

### Changed (2026-11-08: the server's files are FileSources, To-Do 18.15)

The server's files can be on any parley-files file system, not only the local disk.

- **New setting `parley.dns.fileSource`**: the file system of the server's files, a parley-files factory type
  (`sftp`, `jdbc`, `memory`...), with its connection settings as `parley.dns.fileSource.<key>`, as
  `parley.mail.fileSource` is for the mail servers. Every file setting (`parley.dns.dnsDir`, `zoneDir`, `sharedZone`,
  `domainList.file`, `tsigKeyFile`, `dnssecKeyDir`, `dnssecTrustAnchors`, `udpDumpFile`) is a path on it, or a
  `filesource:` URL (a file system of its own); a relative `tsigKeyFile` or `dnssecTrustAnchors` is still under
  `parley.dns.dnsDir`. Zone files' `$INCLUDE`s, journals and the root hints are beside the files that name them.
  Default: the default file system. The server makes its own factory, once (`DnsServer.getFileSourceFactory()`).
- **`java.io.File` is gone from the API**, replaced by `us.bringardner.parley.files.FileSource` (no `File`
  versions are kept): `Zone(FileSource)`, `Zone.getMasterFile()`, `getJournalFile()` and `getIncludedFiles()`,
  `DnsServer.getZoneDirectory()` and `set/getDnssecKeyDir`, `Tsig.KeyRing.load`, `Validator.loadAnchors`,
  `DnssecKey.save`, `load`, `loadDir`, `dirStamp` and `getKeyFile`, `SharedZoneText.check`, `records` and
  `inheritingZone` (the folder), and `UDPProsessor.initUDPProsessor` (the dump file). New:
  `Resolver.initResolver(Properties, FileSourceFactory)`, which the server calls with its own file system, and
  `DnsFiles` (the factory a server's settings name, and the file a setting names).
- **A listed domain's new zone file** is still written whole: a temporary file linked to its name. A file system
  that can't make links says so (the update fails); there is no other way to write it.
- **A DNSSEC key's files** are made with the atomic `createNewFile` (an existing file or link is refused); the
  `.private` file is made readable by its owner only before the key goes in, and refused if the file system still
  says others can read it.
- **Zone files, the TSIG key file and resolv.conf are read as UTF-8** (they were read in the platform's encoding).
- The command-line tools (`NsUpdate`, `NsLookup`, `SshfpTool`, `DnssecKeyTool -d`) take a path on the default file
  system or a `filesource:` URL; `/etc/resolv.conf` and `/etc/ssh` are on the default file system.



### Removed (2026-11-05: the admin port, dynamic entries and the database)

Records now change only with dynamic updates (RFC 2136). The admin port's protocol had no client but
`DnsAdminClient`, and nothing uses it; dynamic names will come back as a store of their own, managed through the
server's API and JMX.

- **The admin port is gone**: `DnsAdminServer`, `DnsAdminClient`, `DnsAdminProcessor`, `DnsAdminConstants` and
  `AdminAuth`, and the settings `parley.dns.adminPort`, `adminHost`, `adminBindAddress`, `adminSecret`, `adminTls`,
  `adminMaxConnections`, `adminIdleTimeout`, `adminMaxLine` and `adminAuthTimeout`. Its `status`, `list` and `mem`
  are on the `Dns` bean (`getState`, `getZones`, `getRecords`, `getStarted`); its `debug` and `reset` (the resolver's
  cache) have no replacement yet.
- **Dynamic entries are gone**: `addDynamic`, `addOrUpdateDynamic`, `removeDynamic`, `getDynamic`,
  `saveDynamicToFile`, the file `dynamic.txt` and `parley.dns.dynamicFileName`. `ZoneSigner.sign` and `SignedZone`
  no longer take them.
- **The database is gone**: `parley.dns.useDatabase` and `parley.dns.jdbc.url`, `.user` and `.password`
  (and the `dynamic_dns` table), with the optional MySQL driver dependency.
- **`DnsServer.setServerSocketFactory` and `getServerSocketFactory` are gone** (only the admin port used them). A
  start that is stopped before it serves still ends with exit code -2.
- Settings that are still set warn at start-up that the name isn't known: take them out.

### Removed (2026-11-05: the driver class setting)

- **`parley.dns.jdbc.driver` and `DnsServer.PROP_JDBC_CLASS` are gone**: JDBC 4 drivers register themselves and JDBC
  finds the one for `parley.dns.jdbc.url`, so the driver only has to be on the class path. A server whose settings
  still have it warns at start-up that it doesn't know the name; take it out. (`parley.dns.jdbcDriver` is no longer
  listed as renamed to it.)

### Changed (2026-11-03: the DNS server reads zone files, it doesn't write them, To-Do 15.5)

- **`DnsServerMXBean` no longer writes files**: `createInheritingZone`, `addSharedRecords`, `changeSharedRecord` and
  `deleteSharedRecord` are gone (the server's only writes are its dynamic updates' journals, and a listed domain's
  zone file when an update first changes it). The bean keeps the read side (`getSharedZoneFile`, `getSharedRecords`,
  `getRecordTypes`, `getErrors`, `reload`). New `SharedZoneText`: a shared zone's records from its text, a text
  checked as the server checks the file, a text for records (with the caller's header), an inheriting zone's text,
  and which record types can be changed, for the program that manages the files (parley-mail-admin writes them).

### Changed (2026-11-03: DMARC report authorizations, To-Do 15.4)

- **The listed domains' DMARC report authorizations are answered only when they are true**: the master zone answers
  `domain._report._dmarc.master` only when the listed domain's DMARC record, as served, sends reports (`rua=` or
  `ruf=`) to an address in the master's domain; before, every listed domain was authorized whatever its record said.
  New setting `parley.dns.reportAuthorizations` (default true) turns them off.

### Changed (2026-11-03: the launcher moved to parley-mail-admin)

- **`DnsServerProvider` moved to parley-mail-admin** with the launcher; this module registers no server provider.
  `DnsServer.main` runs DNS alone with parley-net's `ServerMain.run` (its `Dns` bean on the platform MBean server);
  parley-mail-admin's `DnsMain` runs it with the suite's launcher, so the admin manages it like its other servers.

### Changed (2026-11-02: the server's own configuration, To-Do 11.13)

- **Under parley-net's launcher the DNS server is made from its own configuration**, like the other Parley servers
  (`DnsServerProvider.usesConfiguration()`): the launcher reads `parley-dns.properties` into it and the server, its
  TCP and admin servers and the resolver read only that. Before, the launcher copied the settings files into the
  system properties for it, and `initServer` replaced the system properties with `parley-dns.properties` and the
  JVM's own, so every server in the JVM saw DNS's settings. A `DnsServer` made in code without a configuration still
  loads its settings file into the system properties, as before.
- `parley.dns.udpProcCount`, `parley.dns.tcpProcCount`, `parley.dns.udpDumpFile` and `parley.dns.resolverMaxBacklog`
  are read from the server's settings (they were read from the system properties only). New:
  `Resolver.initResolver(Properties)`, `UDPProsessor.initUDPProsessor(..., dumpFile)` and
  `TCPProsessor.initTCPProsessor(..., settings)`. The provider's description is `DNS` (it named the port from the
  system properties).

### Changed (2026-11-02: parley-net's IPrincipal split, To-Do 3.2)

- **The admin port's permission is `ADMIN`** (was `admin`), as the other servers name it; permission names are
  compared case-sensitively. The admin principal is an identity only (parley-net 2.0.0).

### Changed (2026-11-02: the database settings, To-Do 2.19)

- **The database settings are `parley.dns.jdbc.*`**: `parley.dns.jdbc.url`, `.driver`, `.user` and `.password` (were
  `parley.dns.jdbcUrl`, `jdbcDriver`, `jdbcUser`, `jdbcPassword`, which are no longer read; the start-up check names the new ones).

### Changed (2026-11-02: durations, the settings file's place, root hints; To-Do 2.19)

- **Times are durations** (`5s`, `30m`, `3h`; a bare number is ms, so 1.x's seconds need an `s`): every timeout,
  `maxCacheAge`, `resolverMaxQueueAge`, `resolveTimeout`, and the ones that were in seconds, `maxNegativeTtl`,
  `delegationMaxAge`, `upstreamHoldOffMin`/`Max`, `tsigFudge` and `dnssecValidity` (`14d`). `cacheSweepSeconds` is
  `parley.dns.cacheSweepInterval`.
- **`parley-dns.properties` is looked for in Parley's administrator folder** (`/etc/parley`, `%ProgramData%\Parley`, or
  `$PARLEY_CONF`'s), as every server's settings file is, not the current directory, when `parley.dns.configFile` isn't set.
- **The root hints file is `root.hints`** in `parley.dns.dnsDir` (was `sbelt.prop`).

### Added

- **The settings this module reads are listed** in `META-INF/parley/settings.list`, so a Parley server's
  start-up check (parley-net's `KnownSettings`, To-Do 2.16) knows them and warns only about a setting
  nothing reads. A test checks the list has every name the code here reads.
- **The shared zone** (`parley.dns.sharedZone`): a zone file written with relative names, served under the name
  of every listed domain (relative names in its data too), with RFC 4592 wildcards for their hosts. It is read
  again when it changes; one that fails to load is reported with its file and line and the version read last
  is kept. See the README.
- **Listed domains** (`parley.dns.domainList`, parley-net's `IDomainList`; by default `PropertiesDomainList`
  reading the mail queue's `queue.properties` `domains`, `parley.dns.domainList.file`): one list for mail and
  DNS. Each listed domain with no zone file is served from the shared zone in memory, with its own SOA; its file
  is written only when it gets a record of its own. The master zone serves the listed domains' DMARC report
  authorizations.
- **`$INHERIT`** in a zone file: the zone serves the shared zone's records too, read under its name, and its
  own records add to them or override them by name and type. Updates change the zone's own records.
- **JMX**: `us.bringardner.parley:type=Dns,name=…` (`DnsServerMXBean`): state, the zones (own and inherited
  serials and records), each zone's records marked own or inherited, load errors, reload, and making an
  inheriting zone for a new domain. `DnsServer.main` registers it on the platform MBean server.
- **`DnsServerProvider`**: `dns` in parley-net's launcher (`parley.servers`), so DNS runs and is managed
  like every Parley server (`us.bringardner.parley:type=Server,name=dns`), with its `Dns` bean while it runs;
  `DnsServer.main` runs that launcher.

### Fixed

- The resolver's root servers (`sbelt.prop`) were added again at every start in the same JVM.

### Changed

- **Breaking: the common domains are replaced by the listed domains and the shared zone.** Removed: the in-memory
  list (`DnsServer.addDomain`, `removeDomain`, `isCommon`), the admin port's `add_domain` and `del_domain` and
  `DnsAdminClient.addDomain` / `removeDomain`, the database `domains` table as the list's source, and
  `parley.dns.mailSettings` (use `parley.dns.domainList.file`). `$INHERIT` takes no zone name (a file that
  names one loads with a warning and inherits the shared zone), and JMX `createInheritingZone(zone)` has no
  inheritFrom; `getInheritFrom` gives `shared` (`Zone.SHARED`). The master zone no longer answers for other
  domains.
- **Wildcards follow RFC 4592 in every zone** (they did only in signed zones). Only a leftmost `*` is a wildcard,
  and it stands for one or more labels below the closest encloser; a name that exists, or has names below it,
  is never matched by a wildcard; records from a wildcard are answered with the query name as their owner
  (additional and glue addresses too). Breaking: the positional patterns of earlier versions (`*.*.` for any
  2-label name, `dev.*.*.` and the like, chosen by label count with the last match in the file winning) are
  no longer supported, so the common domains are no longer answered from them (To-Do 13.9 redesigns that).
  Zone files with them still load; each such name is logged as a warning with its file and line
  (`Zone.getLoadWarnings`), and served as the ordinary name it now is. See Wildcards in the README.
- A zone's apex, or a domain the default zone serves, is NODATA for a type it has no records of (was NXDOMAIN
  when it had no other records, though its SOA was answered).

- **`DnsServer.main` runs the server as a service** with parley-net's `ServerMain.run`: settings from the command
  line (which wins) and `parley-dns.properties` in Parley's administrator folder (`/etc/parley`, or the file the server's
  `configFile` property names); it stops on SIGTERM; with its fatal-error handler as before; a failed start exits with 1 (was -1 or -2).

### Changed (needs a configuration change)

- **Property names** (Parley 2.0.0; the old names are no longer read): `JDns.*` is `parley.dns.*`. Most keep
  the rest of their name; `JDns.dnsPort` is `parley.dns.port`, `JDns.master.zone` `parley.dns.masterZone`,
  `JDns.zone.dir` `parley.dns.zoneDir`, `JDns.udp.bindAddress` `parley.dns.udpBindAddress`, `JDns.dump.file`
  `parley.dns.udpDumpFile`, `JDns.ra` `parley.dns.recursionAvailable`, `JDns.jdbcURL` / `JDns.jdbcClass`
  `parley.dns.jdbcUrl` / `parley.dns.jdbcDriver`, `JDns.useDataBase` `parley.dns.useDatabase`, `JDns.properties`
  `parley.dns.configFile`, and the default config file `JDns.properties` is `parley-dns.properties`, and NsLookup's `echoCommand`
  `parley.dns.nslookup.echoCommand`. See the README's table.
- The names 1.0.0 still read with a warning (`UDPProcCount`, `TCPProcCount`, `Resolver.maxBacklog`, and
  `name` / `port` for DnsAdminClient) are no longer read.
- The admin server's prefix is `parley.dns.admin`, the TCP listener's `parley.dns.tcp`.

## parley-dns 1.0.0 (2026-10-16)

BjlDns is now **parley-dns**, part of the Parley library family. The code is the same as
BjlDns 1.0.1-SNAPSHOT; only names changed.

### Changed (needs a code change)

- Maven coordinates: `us.bringardner:bjl_dns` is now `us.bringardner.parley:parley-dns`.
- Packages: `us.bringardner.net.dns` (and `.dnssec`, `.dynamic`, `.resolve`, `.server`, `.util`)
  is now `us.bringardner.parley.dns`. Command lines that name a class change too, for example
  `us.bringardner.parley.dns.server.DnsServer` and `us.bringardner.parley.dns.util.NsLookup`.
- Module name (`Automatic-Module-Name`): `us.bringardner.parley.dns` (none was set before).
- Dependencies: `bjl_core` and `bjl_io` are now `parley-core` and `parley-io`.
- The `JDns.*` configuration properties are unchanged.

### Changed (redesign: parley-dns on the Parley framework)

- parley-dns now depends on **parley-net**. The admin port runs on parley-net's `Server`
  (`DnsAdminServer`, with a `DnsAdminProcessor` per session) and `DnsAdminClient` on its `Client`.
  The admin protocol, properties and replies are unchanged. Each session has its own commands: a
  command's output used to go to the newest connection, logged in or not.
- Zone reloads, dynamic records and re-signing run on their own thread (`DnsMaintenance`), each
  step guarded: an error is logged and the next round goes ahead. They used to run in the admin
  accept loop, where one RuntimeException stopped them for good.
- `FatalErrorHandler` moved to parley-net (`us.bringardner.parley.net.FatalErrorHandler`);
  `JDns.exitOnFatalError` is now `DnsServer.PROP_EXIT_ON_FATAL_ERROR`.
- Removed: `DnsServer.handleAdminConnection` and `createAdminSocket` (use `startAdminServer(port)` /
  `createAdminServer(port)`), and the old `DnsAdminProcessor` constructor `(DnsServer, Socket)`.
- DNS over TCP runs on parley-net's `NioServer` (2-byte `LengthFieldFrameDecoder`): no thread per
  connection; requests are answered on a pool of up to `JDns.tcpMaxConnections` handler threads,
  one at a time per connection. `TCPProsessor`'s static API is unchanged (plus an `initTCPProsessor`
  overload with the per-client limit and reactor count, and `closeListener()`).
  - Round 5 #78: a message that has started must arrive within `JDns.tcpIdleTimeout`; a client
    sending a byte now and then can no longer hold a connection slot.
  - Round 5 #72: new `JDns.tcpMaxConnectionsPerClient` (default 8): one address can't take every
    connection slot.
  - `JDns.tcpProcCount` is now the number of reactor threads; `JDns.tcpTimeout` is no longer used
    for TCP.
  - A client that stops reading a large answer (a zone transfer) is disconnected after the idle
    timeout instead of holding a handler thread.
- `ByteBuffer` is built on parley-io's `WireBuffer`: every read is bounds checked (FORMERR, not an
  exception from the array), and each type's rdata is read through `RR.rdataReader()`, limited to its
  RDLENGTH and required to use all of it (`RR.endOfRdata`). Round 5 fixes:
  - #79: a record whose rdata is shorter or longer than its content is a format error (an MX with
    RDLENGTH 2 used to take its exchange from the next record).
  - #80: compression pointers only point below offset 0x3FFF (names past 16 KiB were corrupted).
  - #81: names are written as ISO-8859-1, as they are read (a label with a high byte was echoed as
    UTF-8 with the wrong length).
  - #82: names in text form use master-file escapes (`\.` inside a label, `\\`, `\DDD`); a label over
    63 octets, an empty label or a name over 255 octets is refused when written instead of corrupting
    the message. `Name.wireLabels`, `Name.escapeLabel`, `ByteBuffer.setName(name, compress)`,
    `setNameAsIs`.
  - #93: canonical form (`Canonical.key`, signing) lower-cases A-Z only (RFC 4034 6.2);
    `Canonical.isBelow` compares labels.
  - #95: A and AAAA rdata must be 4 and 16 bytes; `Section.toString` prints any type or class
    (CLASS254 is NONE, TYPEnnn / CLASSnnn otherwise).
  - #96: RP and AFSDB names are written without compression (RFC 3597 4).
  - `setRdLength` refuses rdata over 65535 bytes; `setRdata` forgets the message the record came from.
- DNSSEC keys use parley-core's crypto helpers (`Ec`, `PrivateKeys`):
  - ECDSA DNSKEYs must be points on the curve; a key that isn't verifies nothing (it used to be
    handed to the JDK as is). Signatures convert between DER and r||s with bounds-checked parsing.
  - Round 5 #94: a new `.private` file is created with `PrivateKeys.writePrivateFile` (new file only,
    so an existing file or symlink is refused; owner-only from the start). Loading a `.private` file
    that its group or everyone can read logs a warning.
- Resolver (round 4 #58, #59, #70):
  - The recursive query queue is an `ArrayBlockingQueue` (one thread woken per query, not all of
    them); `SimpleObjectFIFO` is removed.
  - A queued query older than `JDns.resolverMaxQueueAge` (default 3000 ms) is dropped instead of
    resolved: its client has given up (`ResolverThread.getStale()`).
  - Identical lookups (name, type, class, CD) share one upstream resolution: later askers wait without
    holding a thread and are answered from the cache it fills (`ResolverThread.getCoalesced()`).
  - Resolver threads are virtual threads on Java 21+ (`JDns.resolverVirtualThreads`, default true).
  - Upstream address ranking and hold-off moved to parley-net's `UpstreamHealth`; `ServerA` keeps its
    settings and methods.
- Round 4 #65: answers to TSIG-signed recursive queries are signed (the resolver thread used to
  send them unsigned, so the client rejected them).
- Round 4 #62: upstream servers that answer REFUSED or NOTAUTH, or refer upwards or sideways (lame),
  count as failing for ranking (SERVFAIL, NOTIMP and FORMERR can be about one name and don't); when only such referrals come back the
  client gets SERVFAIL instead of NOERROR without data.
- Round 4 #64: records an upstream server gives for names outside its zone are dropped (a server
  for evil.example can no longer add an address for www.bank.example after a CNAME to it); a CNAME
  chain that ends without the data is followed by asking the target's own servers. Records from the
  root hints' servers (which may be a recursive upstream) are not filtered; out-of-zone glue is
  dropped, so such name servers are looked up separately.
- Round 4 #69: UDP requests up to 64 KB are read whole (larger than 2 KB were cut off); upstream
  answers already were.
- Packaging: the POM takes plugin versions and `distributionManagement` from parley-parent (the old
  source, deploy, surefire and site plugin overrides are gone; the sources jar is built once);
  `nsupdate` / `nslookup` say parley-dns instead of BjlDns; the stale `Readme.txt` is removed.
- Round 5 #84: the UPDATE journal is crash safe: the header is written into an empty journal too,
  each update is framed by `begin`/`end` lines (a torn last update is left out on replay), and a
  failed write is cut off again. Older journals without the framing still replay.
- Round 5 #88: a signed zone that can't be signed again keeps serving its last signed version while
  the signatures are valid (also after its zone file changed), instead of going unsigned; an UPDATE
  or re-sign that can't be signed is not made (nothing journaled).
- Round 5 #89: SHA-1 DS records are ignored when a SHA-256 or SHA-384 one is there (RFC 4509 3).
- Round 5 #90: DNSKEYs with the REVOKE bit (RFC 5011) are not used to validate.
- Round 5 #91, denial proofs: NSEC3 records with unknown flags are ignored (RFC 5155 8.2); a DNAME
  owner, like a delegation, proves nothing below it (RFC 6840 4.1); an NSEC whose next name is below
  the query name can't prove NXDOMAIN (the name exists); an NSEC3 closest encloser that is a
  delegation or DNAME is refused.
- Round 5 #92: SECURE answers in the cache, and validated key sets, are kept no longer than their
  signatures allow (original TTL, expiration; RFC 4035 5.3.3), and served TTLs are capped to match.
- Round 5 #97: an OPT record in the answer or authority section is FORMERR (RFC 6891 6.1.1).
- Round 5 #98: an UPDATE with a newer SOA replaces the whole SOA (names, timers, TTL), not only its
  serial (RFC 2136 3.4.2.2); the journal has a new `soa` entry for it.
- Round 5 #99: a NOTIFY answered with an error is not counted as acknowledged: REFUSED, NOTAUTH and
  the like are logged and not retried (`ZoneNotifier.getRefused()`); SERVFAIL is retried.
- Round 5 #100: a TSIG MAC longer than the hash, or shorter than the larger of 10 bytes and half of
  it, is FORMERR (RFC 8945 5.2.2.1); it was answered BADSIG / BADTRUNC.
- SSHFP (RFC 4255, 6594): the `Sshfp` record (zone files, UPDATE, wire), `SshfpVerifier` to check an SSH
  host key against validated SSHFP records, and `SshfpTool` to print the records for host keys.
- `Base32Hex` and `RenamedProperty` moved to parley-core (`us.bringardner.parley.core.util`); a
  deprecated property name is now logged as a warning rather than an error.

### Changed (behaviour)

- Unsigned dynamic updates allowed by address (`JDns.updateAllow`) are accepted over UDP only from
  this machine (loopback). From other addresses, send them over TCP (`nsupdate -v`) or sign them
  with a key in `JDns.updateKeys`: a UDP source address can be forged.
- A signed UPDATE or zone transfer request is acted on once. The same UPDATE again gets the first
  answer without being applied again; the same transfer request again gets NOTAUTH (BADTIME).
- An UPDATE is REFUSED when one of its changes can't be written to the journal and read back
  unchanged (e.g. a name containing a space).
- A DNSSEC-validated (SECURE) answer carries only the records that were validated.
- PTR targets are written to the dynamic update journal (`<zone>.jnl`) as absolute names. Journals
  written before this kept them without the final dot, and replaying them turned a target such as
  `host.example.` into `host.example.<zone>.`: check PTR records added by dynamic update, or set
  the old journal aside (raise the zone file's serial) once the zone file is up to date.

### Removed

- `us.bringardner.parley.dns.server.AddressMatcher`: use `us.bringardner.parley.core.util.AddressMatcher`
  (parley-core), which it only wrapped.
- `ByteBuffer.chkPointer()` (no protection against pointer loops; name parsing follows
  pointers itself), `ByteBuffer.getInc()` / `setInc(int)` (the buffer grows by doubling) and
  `ResolverThread.notifyThreads()` (did nothing).
- `us.bringardner.parley.dns.dynamic.DynamicDns`. Nothing in the library used it, and when its
  `JDns.jdbc*` properties were missing it fell back to a built-in database host and login.
  Dynamic records are kept by `DnsServer` (`dynamic.txt` or the `JDns.jdbc*` database).
