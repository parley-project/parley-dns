/**
 * <PRE>
 * 
 * Copyright Tony Bringarder 1998, 2025 <A href="http://bringardner.com/tony">Tony Bringardner</A>
 * 
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       <A href="http://www.apache.org/licenses/LICENSE-2.0">http://www.apache.org/licenses/LICENSE-2.0</A>
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *  </PRE>
 *   
 *   
 *	@author Tony Bringardner   
 *
 *
 * ~version~V000.01.04-V000.00.05-V000.00.00-
 */
package us.bringardner.parley.dns.server;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import us.bringardner.parley.core.util.AddressMatcher;
import us.bringardner.parley.dns.resolve.ResolverThread;
import us.bringardner.parley.dns.Cname;
import us.bringardner.parley.dns.DNS;
import us.bringardner.parley.dns.Edns;
import us.bringardner.parley.dns.Header;
import us.bringardner.parley.dns.Message;
import us.bringardner.parley.dns.Mx;
import us.bringardner.parley.dns.Name;
import us.bringardner.parley.dns.Ns;
import us.bringardner.parley.dns.RR;
import us.bringardner.parley.dns.Section;
import us.bringardner.parley.dns.Soa;
import us.bringardner.parley.dns.Svcb;
import us.bringardner.parley.dns.Tsig;
import us.bringardner.parley.dns.dnssec.Canonical;
import us.bringardner.parley.dns.dnssec.DnssecKey;
import us.bringardner.parley.dns.resolve.QueryData;
import us.bringardner.parley.dns.resolve.Resolver;
import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.core.setting.SettingSections;
import us.bringardner.parley.core.setting.SettingType;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.core.hub.HubListener;
import us.bringardner.parley.net.server.ParleyServer;
import us.bringardner.parley.net.server.ListenerInfo;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.files.IRandomAccessStream;
import us.bringardner.parley.net.server.DomainListUnavailableException;
import us.bringardner.parley.net.server.IDomainList;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.net.server.PropertiesDomainList;

/**
 * A DNS Server
 * Creation date: (8/26/2001 5:26:49 AM)
 * @author Tony Bringardner
 */
public class DnsServer extends ParleyServer
{
	/** No longer used: a server needs no primary domain. Kept so an old setting is known, and ignored. */
	public static final String PROP_DEFAULT_ZONE = "parley.dns.masterZone";
	/** The default records' file when {@link #PROP_SHARED_ZONE} is not set, in the data store */
	public static final String DEFAULT_SHARED_ZONE = "shared.zone";
	private boolean primaryDomainNoted;
	public static final String PROP_DNS_PROPERTIES = "parley.dns.configFile";
	public static final String PROP_DEBUG = "parley.dns.debug";
	public static final String PROP_JDNS_RA = "parley.dns.recursionAvailable";

	public static final String PROP_PORT = "parley.dns.port";	
	public static final String PROP_BIND_ADDRESS = "parley.dns.bindAddress";
	public static final String PROP_TIMEOUT = "parley.dns.timeout";

	public static final String PROP_UDP_BIND_ADDRESS = "parley.dns.udpBindAddress";
	public static final String PROP_UDP_PORT = "parley.dns.udpPort";
	public static final String PROP_UDP_TIMEOUT = "parley.dns.udpTimeout";
	/** Largest UDP response in bytes (default 512, RFC 1035). Larger answers are truncated. */
	public static final String PROP_UDP_MAX_RESPONSE = "parley.dns.udpMaxResponse";
	public static final String PROP_EDNS_UDP_SIZE = "parley.dns.ednsUdpSize";
	public static final String PROP_ZONE_CUT_REFERRALS = "parley.dns.zoneCutReferrals";

	public static final String PROP_TCP_PORT = "parley.dns.tcpPort";	
	public static final String PROP_TCP_BIND_ADDRESS = "parley.dns.tcpBindAddress";
	public static final String PROP_TCP_BACKLOG = "parley.dns.tcpBacklog";
	public static final String PROP_TCP_TIMEOUT = "parley.dns.tcpTimeout";
	/** Most TCP connections served at once (default 64). */
	public static final String PROP_TCP_MAX_CONNECTIONS = "parley.dns.tcpMaxConnections";
	/** An idle TCP connection is closed after this many ms (default 10000). */
	public static final String PROP_TCP_IDLE_TIMEOUT = "parley.dns.tcpIdleTimeout";
	/** Most TCP connections from one client address (default 8, 0 for no limit). */
	public static final String PROP_TCP_MAX_CONNECTIONS_PER_CLIENT = "parley.dns.tcpMaxConnectionsPerClient";
	/**
	 * The file system of the server's files: a FileSourceFactory type id ({@code sftp},
	 * {@code jdbc}, {@code memory}...), with its connection settings as
	 * {@code parley.dns.fileSource.KEY} ({@code parley.dns.fileSource.host}...; a secret as a
	 * reference, {@code @file:...}, {@code @keychain:...}). Every file setting
	 * ({@link #PROP_DNS_DIR}, {@link #PROP_ZONE_DIR}, {@link #PROP_SHARED_ZONE},
	 * {@code parley.dns.domainList.file}, {@link #PROP_TSIG_KEY_FILE}, {@link #PROP_DNSSEC_KEY_DIR},
	 * {@code parley.dns.dnssecTrustAnchors}, {@code parley.dns.udpDumpFile}) is a path on it, or a
	 * {@code filesource:} URL (a file system of its own); zone files' {@code $INCLUDE}s, journals
	 * and the root hints are beside the files that name them. Default: the default file system
	 * (the local disk). The server makes its own factory from these settings, once.
	 */
	public static final String PROP_FILE_SOURCE = "parley.dns.fileSource";
	/**
	 * The folder of the server's own files (default: the data store): the root hints are in it, and the relative paths
	 * of {@link #PROP_TSIG_KEY_FILE} and {@code parley.dns.dnssecTrustAnchors} are under it. A path on the server's file
	 * system ({@link #PROP_FILE_SOURCE}) or a {@code filesource:} URL; a relative path, here and in every other setting
	 * that names a file, is in the data store ({@code parley.dns.dataStore}), which the server can't start without.
	 */
	public static final String PROP_DNS_DIR = "parley.dns.dnsDir";
	/**
	 * The folder of the zone files, &lt;domain&gt;.txt (default {@code zones}, in the data
	 * store), on the server's file system ({@link #PROP_FILE_SOURCE}) or a {@code filesource:} URL.
	 */
	public static final String PROP_ZONE_DIR = "parley.dns.zoneDir";
	/** Addresses / networks allowed to transfer zones (AXFR), e.g. "192.0.2.2, 10.0.0.0/8". Default: none. */
	public static final String PROP_AXFR_ALLOW = "parley.dns.axfrAllow";
	/** Secondaries to send NOTIFY to when a zone is loaded or its serial changes, e.g. "192.0.2.2, [2001:db8::2]:53". */
	public static final String PROP_NOTIFY = "parley.dns.notify";
	/** TSIG keys (RFC 8945): "name:algorithm:base64secret" entries, e.g. "xfr.example:hmac-sha256:c2VjcmV0..." */
	public static final String PROP_TSIG_KEYS = "parley.dns.tsigKeys";
	/**
	 * A file of TSIG keys, one "name algorithm base64secret" per line (keeps secrets out of the
	 * properties); a relative path is under {@link #PROP_DNS_DIR}.
	 */
	public static final String PROP_TSIG_KEY_FILE = "parley.dns.tsigKeyFile";
	/** TSIG keys (names) whose signed requests may transfer zones, from any address. */
	public static final String PROP_AXFR_KEYS = "parley.dns.axfrKeys";
	/** Largest clock difference accepted in a TSIG signed request, and the fudge we sign with, a duration (default 5m). */
	public static final String PROP_TSIG_FUDGE = "parley.dns.tsigFudge";
	/** TSIG keys (names) whose signed UPDATE requests may change zones (RFC 2136). */
	public static final String PROP_UPDATE_KEYS = "parley.dns.updateKeys";
	/** Addresses / networks allowed to send unsigned UPDATE requests (default: none; prefer keys). */
	public static final String PROP_UPDATE_ALLOW = "parley.dns.updateAllow";
	/** TSIG key (name) to sign NOTIFY messages with. */
	public static final String PROP_NOTIFY_KEY = "parley.dns.notifyKey";
	/** Attempts per NOTIFY (default 5). */
	public static final String PROP_NOTIFY_RETRIES = "parley.dns.notifyRetries";
	/** First wait for a NOTIFY answer, a duration, doubled after each attempt (default 2s). */
	public static final String PROP_NOTIFY_TIMEOUT = "parley.dns.notifyTimeout";
	/**
	 * The zones this server is a secondary for, separated by commas or spaces: it transfers them from
	 * {@link #PROP_PRIMARY_ADDRESS} (at start, on the primary's NOTIFY and as each SOA says) and stores each as a zone file
	 * in {@link #PROP_ZONE_DIR}. Changes to these zones are made at the primary. Default: none.
	 */
	public static final String PROP_SECONDARY_ZONES = "parley.dns.secondaryZones";
	/** The primary the secondary zones are transferred from: host[:port] (an address, not a name), port 53 by default. */
	public static final String PROP_PRIMARY_ADDRESS = "parley.dns.primaryAddress";
	/** The TSIG key (name) that signs the requests to the primary, and its answers and NOTIFY must be signed with. Default: none. */
	public static final String PROP_PRIMARY_TSIG_KEY = "parley.dns.primaryTsigKey";
	/**
	 * A catalog zone (RFC 9432): the name of a zone listing the member zones of a primary. On a primary (no
	 * {@link #PROP_PRIMARY_ADDRESS}) the server makes the zone itself, from the zones it serves, and raises its serial
	 * when a zone is added or removed. On a secondary (with {@link #PROP_PRIMARY_ADDRESS}) it is the primary's
	 * catalog zone: the server keeps every zone it lists, besides those in {@link #PROP_SECONDARY_ZONES}. Default: none.
	 */
	public static final String PROP_CATALOG_ZONE = "parley.dns.catalogZone";
	/**
	 * The listed domains: the class of the {@link us.bringardner.parley.net.server.IDomainList} that
	 * lists them (default {@link PropertiesDomainList}); its own settings are read with this prefix
	 * and a dot, e.g. parley.dns.domainList.file (a properties file, such as the one an application
	 * keeps its domains in) and parley.dns.domainList.key (default domains). Each listed domain is
	 * served from the shared zone. Default: none listed. See {@link ListedDomains}.
	 */
	public static final String PROP_DOMAIN_LIST = "parley.dns.domainList";
	/**
	 * The shared zone: a zone file written with relative names (@ is the domain), served under the
	 * name of every listed domain and inherited by every zone with a $INHERIT line. Not a *.txt
	 * file in the zone directory (that would be loaded as a zone of its own). Default: none. See
	 * {@link SharedZone}.
	 */
	public static final String PROP_SHARED_ZONE = "parley.dns.sharedZone";
	/**
	 * Whether the master zone answers the DMARC report authorizations (RFC 7489 7.1) of the listed
	 * domains: {@code <domain>._report._dmarc.<master>} TXT {@code v=DMARC1}, for a listed domain
	 * whose DMARC record (as served, from the shared zone or its own zone) sends reports (rua= or
	 * ruf=) to an address in the master zone's domain. Default true. See {@link ListedDomains}.
	 */
	public static final String PROP_REPORT_AUTHORIZATIONS = "parley.dns.reportAuthorizations";
	/**
	 * Directory of the zones' DNSSEC keys (K&lt;zone&gt;.+alg+tag.key and .private), on the
	 * server's file system ({@link #PROP_FILE_SOURCE}) or a {@code filesource:} URL. Default: the
	 * zone directory. A zone with keys is signed.
	 */
	public static final String PROP_DNSSEC_KEY_DIR = "parley.dns.dnssecKeyDir";
	/** How long DNSSEC signatures are valid, e.g. 14d (the default); zones are signed again when a quarter of it is left. */
	public static final String PROP_DNSSEC_VALIDITY = "parley.dns.dnssecValidity";
	/** Zones to sign with NSEC3 instead of NSEC: a list of zone names, or * for all. Default: none. */
	public static final String PROP_DNSSEC_NSEC3 = "parley.dns.dnssecNsec3";
	/** NSEC3 extra hash iterations (default 0, as RFC 9276 recommends; at most 100). */
	public static final String PROP_DNSSEC_NSEC3_ITERATIONS = "parley.dns.dnssecNsec3Iterations";
	/** NSEC3 salt in hex, or - for none (the default, as RFC 9276 recommends). */
	public static final String PROP_DNSSEC_NSEC3_SALT = "parley.dns.dnssecNsec3Salt";

	/** UDP listener threads (was UDPProcCount, still read). */
	public static final String PROP_UDP_PROC_COUNT = "parley.dns.udpProcCount";
	/** TCP reactor threads, which read and write the connections (was TCPProcCount, still read). */
	public static final String PROP_TCP_PROC_COUNT = "parley.dns.tcpProcCount";
	/**
	 * "false": a JVM error (OutOfMemoryError...) in any thread is logged but doesn't stop the
	 * process. By default main() halts it so a supervisor can start a clean one (parley-net's
	 * FatalErrorHandler).
	 */
	public static final String PROP_EXIT_ON_FATAL_ERROR = "parley.dns.exitOnFatalError";
	public static final String DEFAULT_DNS_DIR = "/data/services/dns/config";


	//  Zone reloads and re-signing, on a thread of their own
	private volatile java.util.concurrent.ScheduledExecutorService maintenance;
	//  UDP/TCP processor threads started by initServer (for stopAndWait)
	private final List<Thread> workers = new java.util.concurrent.CopyOnWriteArrayList<Thread>();
	private static volatile boolean shutdown = false;
	private static volatile boolean _debug = true;
	private boolean standAlone=false;
	//  Startup outcome for awaitStarted(): the latch opens when run() is either
	//  serving or has given up; startupFailure says which.
	private volatile java.util.concurrent.CountDownLatch startLatch = new java.util.concurrent.CountDownLatch(1);
	private volatile StartupException startupFailure;
	private java.util.Date startTime = new java.util.Date();

	//  Recursion Available
	private volatile boolean recursionAvailable = true;


	//  Directory where all DNS info is stored
	private FileSource dnsDir;
	//  The data store, where the server keeps its files (see requireDataStore)
	private volatile FileSource store;

	//  The file system of the server's files (parley.dns.fileSource): made once, see getFileSourceFactory
	private volatile FileSourceFactory fileSourceFactory;
	private final Object fileSourceLock = new Object();

	/**
	 * Immutable snapshot of the zones being served. Queries read one snapshot;
	 * a reload builds a complete new one and publishes it in a single volatile
	 * write, so a query never sees a half-loaded (or empty) set of zones.
	 */
	private static final class ZoneSet {
		static final ZoneSet EMPTY = new ZoneSet(Collections.<String,Zone>emptyMap(), Collections.<String,Zone>emptyMap());
		/** lower case zone name -> zone (unmodifiable) */
		final Map<String, Zone> zones;
		/** zone file name -> zone loaded from it (unmodifiable) */
		final Map<String, Zone> byFile;

		ZoneSet(Map<String, Zone> zones, Map<String, Zone> byFile) {
			this.zones = zones;
						this.byFile = byFile;
		}
	}

	// This information applies to all auth zones unless otherwise defined
	private volatile ZoneSet zoneSet = ZoneSet.EMPTY;
	//  zone file name -> lastModified, as seen by the last load attempt (successful or not)
	private volatile Map<String, Long> lastSeenZoneFiles = null;


	// These servers are used to forward requests
	//private ArrayList forwarders;

	//  The listed domains (parley.dns.domainList), or null
	private volatile ListedDomains listedDomains;
	//  The shared zone (parley.dns.sharedZone), or null
	private volatile SharedZone sharedZone;
	//  parley.dns.reportAuthorizations, read with the listed domains
	private volatile boolean reportAuthorizations = true;

	//  Zone transfer allow-list (parley.dns.axfrAllow) and NOTIFY sender (parley.dns.notify)
	private volatile AddressMatcher axfrAllow = AddressMatcher.NONE;
	private volatile Tsig.KeyRing tsigKeys = Tsig.KeyRing.EMPTY;
	private volatile int tsigFudge = Tsig.DEFAULT_FUDGE;
	private volatile java.util.Set<String> axfrKeys = Collections.emptySet();
	private volatile java.util.Set<String> updateKeys = Collections.emptySet();
	private volatile AddressMatcher updateAllow = AddressMatcher.NONE;
	private volatile ZoneNotifier notifier;
	/** Largest message of a zone transfer (a transfer is several messages). */
	static final int AXFR_MESSAGE_SIZE = 16*1024;
	//  How often maintenance runs by default (ms)
	private long acceptTimeout = 60000; //  one minute


	//  Number of UDP Processor to create
	private int UDPProcCount = 10;
	private UDPProsessor [] UDPProcs;

	//  When it started serving (ms since the epoch), or 0; the TCP port it serves (for JMX)
	private volatile long startedAt;
	private volatile int servingTcpPort;
	//  Zone files that failed to load and zones that can't inherit: file or zone -> why (for JMX)
	private final Map<String, String> zoneErrors = new ConcurrentHashMap<String, String>();
	//  The management bean's name, once registered
	private volatile javax.management.ObjectName managementName;
	private volatile javax.management.MBeanServer managementServer;

	//  TCP reactor threads (NioServer). Requests are answered on a separate
	//  pool (parley.dns.tcpMaxConnections threads), so one is enough; it was 4.
	private int TCPProcCount = 1;

	//  Answer names at or below a delegation (NS records below the apex)
	//  with a referral. parley.dns.zoneCutReferrals=false restores the old
	//  behaviour for zones that list NS records on ordinary hosts.
	private volatile boolean zoneCutReferrals = true;

	public boolean isZoneCutReferrals() {
		return zoneCutReferrals;
	}

	public void setZoneCutReferrals(boolean on) {
		zoneCutReferrals = on;
	}

	/** Number of TCP reactor threads (property parley.dns.tcpProcCount). */
	public int getTcpProcCount() {
		return TCPProcCount;
	}	
	//  True while what initServer() started is there to be stopped
	private volatile boolean servicesUp = false;
	private FileSource zoneDir;


	/**
	 * Server constructor comment.
	 */
	public DnsServer() {
		super(Message.DNSPORT);
		setPropertyPrefix("parley.dns");
		setName("DNS-Server");
		setDaemon(true);
		//  the TCP side; initServer() sets the port, address and limits from the DNS settings
		setProcessorFactory(() -> new TCPProsessor.ConnectionProcessor(this));
		setMaxConnectionsPerClient(TCPProsessor.DEFAULT_MAX_CONNECTIONS_PER_CLIENT);
		setTcpNoDelay(true);
		//  no busy message on the DNS port: a refused connection is just closed
		setServerBusyMessage(null);
	}

	@Override
	protected int getDefaultMaxConnections() {
		return TCPProsessor.DEFAULT_MAX_CONNECTIONS;
	}

	@Override
	protected long getDefaultMaxIdleTime() {
		return TCPProsessor.DEFAULT_IDLE_TIMEOUT;
	}

	//  TCP connections closed at once because there were too many
	private final AtomicLong rejected = new AtomicLong();

	@Override
	protected Admission admit(InetAddress client, Object remote) {
		Admission ret = super.admit(client, remote);
		if( ret != Admission.ADMITTED ) {
			rejected.incrementAndGet();
		}
		return ret;
	}

	@Override
	public byte[] getBusyReply(HubListener listener) {
		return new byte[0];
	}

	/** TCP connections closed at once because maxConnections (or maxConnectionsPerClient) were already open. */
	public long getRejected() {
		return rejected.get();
	}

	/*
	 * Add a new Zone to the global data
	 */
	public synchronized void addZone(Zone zone) {
		ZoneSet cur = zoneSet;
		reloadDnssecKeys();
		Map<String, Zone> zones = new HashMap<String, Zone>(cur.zones);
		String key = zone.getName().toLowerCase();
		zones.put(key,zone);
		//  Signed if the key directory has keys for it
		zones.put(key, prepareZone(zone, cur.zones.get(key), true, zones));
		zoneSet = new ZoneSet(Collections.unmodifiableMap(zones), cur.byFile);
	}


	public boolean isStandAlone() {
		return standAlone;
	}

	public void setStandAlone(boolean standAlone) {
		this.standAlone = standAlone;


	}

	/**
	 * Why the server could not start (see {@link DnsServer#awaitStarted(long)}).
	 * The exit code is what main() exits with: -1 when the configuration, zones or
	 * UDP/TCP sockets could not be set up, -2 when it was stopped while starting.
	 */
	public static class StartupException extends IOException {
		private static final long serialVersionUID = 1L;
		private final int exitCode;

		public StartupException(String message, Throwable cause, int exitCode) {
			super(message, cause);
			this.exitCode = exitCode;
		}

		public int getExitCode() {
			return exitCode;
		}
	}

	/**
	 * Wait until the server started by {@link #start()} is serving.
	 * 
	 * @param timeoutMs how long to wait (0 or less: no limit)
	 * @throws StartupException if the server could not start; everything it had
	 *   started (UDP/TCP threads, resolver) has been stopped again
	 * @throws IOException if it has not finished starting within timeoutMs
	 */
	public void awaitStarted(long timeoutMs) throws IOException, InterruptedException {
		java.util.concurrent.CountDownLatch latch = startLatch;
		long end = timeoutMs <= 0 ? Long.MAX_VALUE : System.currentTimeMillis()+timeoutMs;
		//  serving is isRunning(); the latch opens when the start has failed
		while( !isRunning() && !latch.await(10, TimeUnit.MILLISECONDS) ) {
			if( System.currentTimeMillis() > end ) {
				throw new IOException("DNS server did not start within "+timeoutMs+" ms");
			}
		}
		StartupException ex = startupFailure;
		if( ex != null ) {
			throw ex;
		}
	}

	public java.util.Date getStartTime() {
		return startTime;
	}

	/**
	 * Find the closest Zone that matches this Question (Section)
	 **/
	public UDPProsessor [] getUDPProsessors() {
		return UDPProcs;
	}

	/**
	 * Find the closest Zone that matches this Question (Section)
	 **/
	public Zone getZone(String zoneName) {

		Zone ret = zoneSet.zones.get(zoneName.toLowerCase());


		return ret;
	}

	/**
	 * Find the closest Zone that matches this Question (Section)
	 **/
	public  Zone getZone(Section question) {


		Zone ret = null;
		Name target = question.getNameAsName();

		while( target != null && (ret=getZone(target.toString()))== null ) {
			target = target.getParentName();
		}
		return ret;
	}

	/**
	 * Find the closest Zone that matches this Question (Section)
	 **/
	public Map<String, Zone> getZones() {
		//  unmodifiable snapshot
		return zoneSet.zones;
	}

	/**
	 * Initialize the server from properties
	 * @throws IOException 
	 */

	public void initServer() throws IOException 	{

		if(UDPProcs != null ) {
			logError("init called when UDPProcs is not null");
			return;
		}

		String tmp = null;

		store = requireDataStore();
		initFromProperties();
		if(!dnsDir.exists()) {
			throw new IOException("The DNS folder "+dnsDir+" ("+PROP_DNS_DIR+") doesn't exist");
		}

		//  A secondary first brings in the zones it has no file for (one that can't be had is retried by the maintenance)
		SecondaryZones sec = secondaries;
		if( sec != null ) {
			sec.start();
		}
		loadZones();
		if( sec != null ) {
			//  zones a catalog zone gave are transferred now, not at the next round of maintenance
			sec.maintain();
		}

		int alltimeout = durationProperty(PROP_TIMEOUT, 5000);
		int dnsPort = intProperty(PROP_PORT, Message.DNSPORT);

		InetAddress bindAddress = InetAddress.getLoopbackAddress();
		if( (tmp=stringProperty(PROP_BIND_ADDRESS)) != null) {
			bindAddress = createBindAddress(tmp);
		}

		//  ---- UDP (each setting falls back to the general one)
		int udpPort = intProperty(PROP_UDP_PORT, dnsPort);
		InetAddress udpAddress = bindAddress;
		if( (tmp=stringProperty(PROP_UDP_BIND_ADDRESS)) != null) {
			udpAddress = createBindAddress(tmp);
		}
		//  (parley.dns.udpTimeout used to overwrite the general timeout instead of
		//  setting the UDP one, so it changed the TCP timeout and not UDP's)
		int udpTimeout = durationProperty(PROP_UDP_TIMEOUT, alltimeout);
		UDPProsessor.setMaxResponseSize(intProperty(PROP_UDP_MAX_RESPONSE, UDPProsessor.getMaxResponseSize()));
		Edns.setServerUdpSize(intProperty(PROP_EDNS_UDP_SIZE, Edns.DEFAULT_UDP_SIZE));
		String refs = stringProperty(PROP_ZONE_CUT_REFERRALS);
		if( refs != null ) {
			zoneCutReferrals = refs.trim().toLowerCase().startsWith("t");
		}

		servicesUp = true;
		UDPProcs = new UDPProsessor[UDPProcCount];
		Thread t = null;
		log("UDP bindAddress = "+udpAddress+":"+udpPort+" timeout="+udpTimeout+" maxResponse="+UDPProsessor.getMaxResponseSize());
		String dump = stringProperty(UDPProsessor.PROP_UDP_DUMP_FILE);
		UDPProsessor.initUDPProsessor(udpPort,udpAddress,udpTimeout,dump == null || dump.equals("null") ? null : file(dump));

		for(int i=0; i< UDPProcs.length; i++ ) {
			UDPProcs[i] = new UDPProsessor(this,i);
			t = new Thread(UDPProcs[i]);
			t.setName("UDPProc"+i);
			workers.add(t);
			t.start();
		}

		//  ---- TCP: the server's own listener, opened by ParleyServer.run()
		int tcpPort = intProperty(PROP_TCP_PORT, dnsPort);
		servingTcpPort = tcpPort;
		int backlog = intProperty(PROP_TCP_BACKLOG, 10);
		//  (parley.dns.tcpBindAddress used to be read and then ignored)
		InetAddress tcpAddress = bindAddress;
		if( (tmp=stringProperty(PROP_TCP_BIND_ADDRESS)) != null) {
			tcpAddress = createBindAddress(tmp);
		}
		int tcpMaxConnections = intProperty(PROP_TCP_MAX_CONNECTIONS, TCPProsessor.DEFAULT_MAX_CONNECTIONS);
		int tcpIdleTimeout = durationProperty(PROP_TCP_IDLE_TIMEOUT, TCPProsessor.DEFAULT_IDLE_TIMEOUT);
		int tcpMaxPerClient = intProperty(PROP_TCP_MAX_CONNECTIONS_PER_CLIENT, TCPProsessor.DEFAULT_MAX_CONNECTIONS_PER_CLIENT);
		//  (super: these are the TCP values, the port and bind address settings are UDP's too)
		super.setPort(tcpPort);
		super.setBindAddr(tcpAddress);
		setBacklog(backlog);
		setMaxConnections(tcpMaxConnections > 0 ? tcpMaxConnections : TCPProsessor.DEFAULT_MAX_CONNECTIONS);
		setMaxConnectionsPerClient(Math.max(0, tcpMaxPerClient));
		setMaxIdleTime(tcpIdleTimeout > 0 ? tcpIdleTimeout : TCPProsessor.DEFAULT_IDLE_TIMEOUT);

		log("TCP bindAddress = "+tcpAddress+":"+tcpPort+" backlog="+backlog
				+" maxConnections="+tcpMaxConnections+" maxConnectionsPerClient="+tcpMaxPerClient
				+" idleTimeout="+tcpIdleTimeout);

		//  the resolver (one per JVM) with this server's settings: its configuration, or the system properties
		us.bringardner.parley.dns.resolve.Resolver.initResolver(settings(), getFileSourceFactory(), dnsDir);


		log("JDns Server init Complete");
	}  

	/** @return the trimmed property value, or null if it is not set or empty */
	private String stringProperty(String name) {
		String ret = getProperty(name);
		if( ret != null ) {
			ret = ret.trim();
			if( ret.isEmpty() ) {
				ret = null;
			}
		}
		return ret;
	}

	/**
	 * @return the integer value of a property, or def if it is not set or empty
	 * @throws IOException naming the property if the value is not a number
	 */
	/** A duration property in milliseconds (see parley-core's Durations), or def if it is not set or empty */
	int durationProperty(String name, int def) throws IOException {
		String tmp = stringProperty(name);
		if( tmp == null ) {
			return def;
		}
		try {
			return us.bringardner.parley.core.util.Durations.toIntMillis(us.bringardner.parley.core.util.Durations.parse(tmp));
		} catch(IllegalArgumentException ex) {
			throw new IOException("Invalid duration for "+name+": "+ex.getMessage());
		}
	}

	/** A duration property in whole seconds (rounded up), for settings DNS keeps in seconds, or def (seconds) */
	int durationSecondsProperty(String name, int def) throws IOException {
		String tmp = stringProperty(name);
		if( tmp == null ) {
			return def;
		}
		try {
			//  a number alone is seconds, as in 1.x; 5m and 300 are the same
			return (int) Math.min(Integer.MAX_VALUE, us.bringardner.parley.core.util.Durations.parse(tmp, java.util.concurrent.TimeUnit.SECONDS));
		} catch(IllegalArgumentException ex) {
			throw new IOException("Invalid duration for "+name+": "+ex.getMessage());
		}
	}

	int intProperty(String name, int def) throws IOException {
		String tmp = stringProperty(name);
		if( tmp == null ) {
			return def;
		}
		try {
			return Integer.parseInt(tmp);
		} catch(NumberFormatException ex) {
			throw new IOException("Invalid number for "+name+": '"+tmp+"'");
		}
	}

	//  parley.dns.notifyKey (applied by setNotifyTargets)
	private volatile String notifyKeyName;

	/** The TSIG keys (initServer reads parley.dns.tsigKeys and parley.dns.tsigKeyFile). */
	public Tsig.KeyRing getTsigKeys() {
		return tsigKeys;
	}

	public void setTsigKeys(Tsig.KeyRing keys) {
		tsigKeys = keys == null ? Tsig.KeyRing.EMPTY : keys;
		if( !tsigKeys.isEmpty() ) {
			log("TSIG keys: "+tsigKeys.size());
		}
	}

	//  Round 5 #85: MACs of signed UPDATE / transfer requests already accepted
	private final Tsig.ReplayCache tsigReplays = new Tsig.ReplayCache();

	/** The MACs of accepted signed UPDATE and zone transfer requests (each is accepted once). */
	public Tsig.ReplayCache getTsigReplays() {
		return tsigReplays;
	}

	/** Largest clock difference (seconds) for TSIG, 1-65535 (initServer reads parley.dns.tsigFudge). */
	public int getTsigFudge() {
		return tsigFudge;
	}

	public void setTsigFudge(int seconds) {
		tsigFudge = Tsig.checkFudge(seconds);
	}

	/** TSIG keys whose signed requests may transfer zones (initServer reads parley.dns.axfrKeys). */
	public void setAxfrKeys(String list) {
		axfrKeys = keyNames(list, PROP_AXFR_KEYS);
	}

	/** TSIG keys whose signed UPDATE requests may change zones (initServer reads parley.dns.updateKeys). */
	public void setUpdateKeys(String list) {
		updateKeys = keyNames(list, PROP_UPDATE_KEYS);
	}

	/** Who may send unsigned UPDATE requests (initServer reads parley.dns.updateAllow). */
	public void setUpdateAllow(String list) {
		updateAllow = AddressMatcher.parse(list);
	}

	private java.util.Set<String> keyNames(String list, String prop) {
		java.util.Set<String> ret = new java.util.HashSet<String>();
		if( list != null ) {
			for(String k : list.trim().split("[,\\s]+")) {
				if( !k.isEmpty() ) {
					Tsig.Key key = tsigKeys.get(k);
					if( key == null ) {
						throw new IllegalArgumentException(prop+" names an unknown TSIG key: "+k);
					}
					ret.add(key.getName());
				}
			}
		}
		return Collections.unmodifiableSet(ret);
	}

	/** The TSIG key to sign NOTIFY with (set before setNotifyTargets). */
	public void setNotifyKey(String name) {
		notifyKeyName = name;
	}

	/** Who may transfer zones (initServer reads parley.dns.axfrAllow). */
	public void setAxfrAllow(String list) {
		axfrAllow = AddressMatcher.parse(list);
		if( !axfrAllow.isEmpty() ) {
			log("Zone transfers allowed for "+axfrAllow);
		}
	}

	/** Where to send NOTIFY (initServer reads parley.dns.notify); null or empty: nowhere. */
	public void setNotifyTargets(String list, int retries, int timeoutMs) {
		ZoneNotifier old = notifier;
		Tsig.Key key = null;
		String kn = notifyKeyName;
		if( kn != null && !kn.trim().isEmpty() ) {
			key = tsigKeys.get(kn.trim());
			if( key == null ) {
				throw new IllegalArgumentException(PROP_NOTIFY_KEY+" names an unknown TSIG key: "+kn);
			}
		}
		ZoneNotifier n = new ZoneNotifier(list, retries, timeoutMs, key, tsigFudge);
		notifier = n.getTargets().isEmpty() ? null : n;
		if( old != null ) {
			old.shutdown();
		}
	}

	/** The NOTIFY sender, or null if parley.dns.notify is not set. */
	public ZoneNotifier getNotifier() {
		return notifier;
	}

	//  The zones this server is a secondary for (parley.dns.secondaryZones), or null
	private volatile SecondaryZones secondaries;
	//  The catalog zone this server makes (parley.dns.catalogZone on a primary), or null
	private volatile String catalogZoneName;

	/**
	 * Make this server publish a catalog zone (RFC 9432) of the zones it is the primary for, under this name
	 * (initServer reads parley.dns.catalogZone on a server with no parley.dns.primaryAddress).
	 *
	 * @param name the catalog zone's name, or null for none
	 */
	public void setCatalogZone(String name) {
		catalogZoneName = blank(name) ? null : SecondaryZones.normalize(name);
	}

	/** The name of the catalog zone this server makes, or null. */
	public String getCatalogZone() {
		return catalogZoneName;
	}

	/** The secondary zones, or null when this server is a secondary for none. */
	public SecondaryZones getSecondaries() {
		return secondaries;
	}

	/**
	 * Make this server a secondary for the zones (initServer reads parley.dns.secondaryZones,
	 * parley.dns.primaryAddress and parley.dns.primaryTsigKey). Set the TSIG keys first.
	 *
	 * @param zoneNames the zones, separated by commas or spaces; null or empty: none
	 * @param primaryAddress the primary, host[:port] with an address for host
	 * @param keyName the TSIG key's name, or null for no key
	 */
	public void setSecondaryZones(String zoneNames, String primaryAddress, String keyName, int timeoutMs) {
		setSecondaryZones(zoneNames, null, primaryAddress, keyName, timeoutMs);
	}

	/**
	 * Make this server a secondary for the zones and for the members of the primary's catalog zone
	 * (initServer reads parley.dns.catalogZone too).
	 *
	 * @param catalogZone the primary's catalog zone (RFC 9432), or null
	 */
	public void setSecondaryZones(String zoneNames, String catalogZone, String primaryAddress, String keyName, int timeoutMs) {
		SecondaryZones old = secondaries;
		if( blank(zoneNames) && blank(catalogZone) ) {
			secondaries = null;
		} else {
			if( primaryAddress == null || primaryAddress.trim().isEmpty() ) {
				throw new IllegalArgumentException(PROP_PRIMARY_ADDRESS+" isn't set: it names the primary for "+PROP_SECONDARY_ZONES+" and "+PROP_CATALOG_ZONE);
			}
			List<InetSocketAddress> targets = ZoneNotifier.parseTargets(primaryAddress);
			if( targets.size() != 1 ) {
				throw new IllegalArgumentException(PROP_PRIMARY_ADDRESS+" names one primary, not "+targets.size()+": "+primaryAddress);
			}
			Tsig.Key key = null;
			if( keyName != null && !keyName.trim().isEmpty() ) {
				key = tsigKeys.get(keyName.trim());
				if( key == null ) {
					throw new IllegalArgumentException(PROP_PRIMARY_TSIG_KEY+" names an unknown TSIG key: "+keyName);
				}
			}
			secondaries = new SecondaryZones(new SecondaryZones.Host() {
				@Override
				public FileSource getZoneDir() {
					try {
						FileSource d = file(getProperty(PROP_ZONE_DIR,"zones")).getCanonicalFile();
						if( !d.exists() ) {
							d.mkdirs();
						}
						return d;
					} catch(IOException e) {
						throw new IllegalStateException("Can't reach the zone folder ("+PROP_ZONE_DIR+"): "+e.getMessage(), e);
					}
				}

				@Override
				public Zone getZone(String zoneName) {
					return DnsServer.this.getZone(zoneName);
				}

				@Override
				public void reloadZones() throws IOException {
					loadZones();
				}
			}, zoneNames, catalogZone, targets.get(0), key, tsigFudge, timeoutMs);
			log(secondaries.toString());
		}
		if( old != null ) {
			old.shutdown();
		}
	}

	private InetAddress createBindAddress(String tmp) throws UnknownHostException {
		InetAddress ret = InetAddress.getLoopbackAddress();
		if( tmp.equals("localhost")) {
			//  Kept for compatibility, but surprising: "localhost" here means
			//  this host's own name/address, not the loopback interface
			ret = InetAddress.getLocalHost();
			logError("Bind address 'localhost' means this host's address "+ret
					+" (reachable from the network), not the loopback; use 127.0.0.1 to listen on loopback only");
		} else {
			ret = InetAddress.getByName(tmp);
		}
		if( ret == null) {
			ret = InetAddress.getLocalHost();
		}
		return ret;
	}

	/**
	 * Initialize the server from properties
	 */
	private void initFromProperties() {
		String tmp = null;
		try {
			String folder = stringProperty(PROP_DNS_DIR);
			dnsDir = folder == null ? store : file(folder);
			Tsig.KeyRing keys = Tsig.KeyRing.parse(stringProperty(PROP_TSIG_KEYS));
			String keyFile = stringProperty(PROP_TSIG_KEY_FILE);
			if( keyFile != null ) {
				//  Relative to parley.dns.dnsDir, like the other files
				keys = keys.with(Tsig.KeyRing.load(DnsFiles.resolve(getFileSourceFactory(), dnsDir, keyFile)));
			}
			setTsigKeys(keys);
			setTsigFudge(durationSecondsProperty(PROP_TSIG_FUDGE, Tsig.DEFAULT_FUDGE));
			setAxfrKeys(stringProperty(PROP_AXFR_KEYS));
			setUpdateKeys(stringProperty(PROP_UPDATE_KEYS));
			setUpdateAllow(stringProperty(PROP_UPDATE_ALLOW));
			setAxfrAllow(stringProperty(PROP_AXFR_ALLOW));
			notifyKeyName = stringProperty(PROP_NOTIFY_KEY);
			String kd = stringProperty(PROP_DNSSEC_KEY_DIR);
			setDnssecKeyDir(kd == null ? null : file(kd));
			setDnssecValidity(durationSecondsProperty(PROP_DNSSEC_VALIDITY, dnssecValidity));
			setDnssecNsec3(stringProperty(PROP_DNSSEC_NSEC3),
					us.bringardner.parley.dns.dnssec.Nsec3Params.parse(intProperty(PROP_DNSSEC_NSEC3_ITERATIONS, 0),
							stringProperty(PROP_DNSSEC_NSEC3_SALT)));
			setNotifyTargets(stringProperty(PROP_NOTIFY),
					intProperty(PROP_NOTIFY_RETRIES, ZoneNotifier.DEFAULT_RETRIES),
					durationProperty(PROP_NOTIFY_TIMEOUT, ZoneNotifier.DEFAULT_TIMEOUT));
			//  A catalog zone is read from the primary when there is one, and made by this server when there is none
			String catalog = stringProperty(PROP_CATALOG_ZONE);
			boolean consumer = !blank(stringProperty(PROP_PRIMARY_ADDRESS));
			setSecondaryZones(stringProperty(PROP_SECONDARY_ZONES), consumer ? catalog : null, stringProperty(PROP_PRIMARY_ADDRESS),
					stringProperty(PROP_PRIMARY_TSIG_KEY), ZoneTransferClient.DEFAULT_TIMEOUT);
			setCatalogZone(consumer ? null : catalog);
		} catch(IOException ex) {
			throw new IllegalArgumentException(ex);
		}
		if( (tmp=getProperty(PROP_DEBUG)) != null) {
			_debug = tmp.toLowerCase().equals("true");
		}

		if( (tmp=getProperty(PROP_JDNS_RA)) != null) {
			recursionAvailable = tmp.toLowerCase().equals("true");
		}


		if( (tmp=getProperty(PROP_UDP_PROC_COUNT)) != null)  {
			try { UDPProcCount =Integer.parseInt(tmp.trim()); } catch(Exception ex) {
				logError("Invalid number for "+PROP_UDP_PROC_COUNT+": '"+tmp+"', using "+UDPProcCount);
			}
		}
		if( (tmp=getProperty(PROP_TCP_PROC_COUNT)) != null)  {
			try { TCPProcCount =Integer.parseInt(tmp.trim()); } catch(Exception ex) {
				logError("Invalid number for "+PROP_TCP_PROC_COUNT+": '"+tmp+"', using "+TCPProcCount);
			}
		}

	}

	/**
	 * 
	 * Creation date: (6/16/2003 10:38:48 AM)
	 * @return boolean
	 */
	public static boolean isDebug() {
		return _debug;
	}

	/**
	 * 
	 * Creation date: (6/27/2003 6:47:28 AM)
	 * @return boolean
	 */
	public boolean isRecursionAvailable() {
		return recursionAvailable;
	}

	/**
	 * 
	 * Creation date: (6/16/2003 10:38:48 AM)
	 * @return boolean
	 */
	public static boolean isShutdown() {
		return shutdown;
	}



	//  What an application set on this server (applySettings): used before the system properties and settings files
	private final Map<String, String> given = new ConcurrentHashMap<String, String>();

	private static final String TCP_PREFIX = "parley.dns.tcp.";
	private static final java.util.Set<String> TCP_PREFIXED = java.util.Set.of("parley.dns.allowedClients",
			"parley.dns.writeTimeout", "parley.dns.keepAlive", "parley.dns.reuseAddress");

	@Override
	public String getProperty(String name, String defaultValue) {
		//  (null while the super class is being constructed)
		String ret = given == null || name == null ? null : given.get(name);
		if( ret == null ) {
			ret = super.getProperty(name, null);
		}
		//  the TCP listener was a server of its own, with the prefix parley.dns.tcp
		if( ret == null && name != null && TCP_PREFIXED.contains(name) ) {
			ret = super.getProperty(TCP_PREFIX+name.substring("parley.dns.".length()), null);
		}
		return ret != null ? ret : defaultValue;
	}

	private void give(String name, String value) {
		if( value == null || value.trim().isEmpty() ) {
			given.remove(name);
		} else {
			given.put(name, value.trim());
		}
	}

	@Override
	public void setPort(int port) {
		super.setPort(port);
		give(PROP_PORT, port < 0 ? null : String.valueOf(port));
	}

	@Override
	public void setBindAddr(InetAddress address) {
		super.setBindAddr(address);
		give(PROP_BIND_ADDRESS, address == null ? null : address.getHostAddress());
	}

	/** The settings: the system properties, with what was set on this server over them. */
	private Properties settings() {
		if( given.isEmpty() ) {
			return System.getProperties();
		}
		Properties ret = new Properties();
		ret.putAll(System.getProperties());
		ret.putAll(given);
		return ret;
	}

	/**
	 * The file system of the server's files ({@link #PROP_FILE_SOURCE}): made, and connected, the
	 * first time it is needed, from the settings then; the default file system when the setting
	 * isn't set.
	 *
	 * @throws IOException if there is no such file system or it can't connect (tried again next time)
	 */
	public FileSourceFactory getFileSourceFactory() throws IOException {
		FileSourceFactory ret = fileSourceFactory;
		if( ret == null ) {
			synchronized(fileSourceLock) {
				ret = fileSourceFactory;
				if( ret == null ) {
					ret = DnsFiles.factory(getProperty(PROP_FILE_SOURCE), settings());
					fileSourceFactory = ret;
				}
			}
		}
		return ret;
	}

	/**
	 * The file a setting names: a filesource: URL (its own file system), an absolute path on the server's, or a
	 * relative path in the data store.
	 */
	private FileSource file(String value) throws IOException {
		FileSource root = store;
		return root == null ? getFileSourceFactory().resolve(value) : DnsFiles.resolve(getFileSourceFactory(), root, value);
	}

	/**
	 * The data store, which a DNS server can't start without. start() has the framework open it before the server's
	 * thread runs initServer().
	 */
	private FileSource requireDataStore() throws IOException {
		FileSource ret = getDataStore();
		if( ret == null ) {
			throw new IOException("A DNS server needs a data store: set "+propertyName(PROPERTY_DATA_STORE)+" to the folder that holds its files");
		}
		if( !ret.isDirectory() ) {
			throw new IOException("The data store "+FileSourceFactory.safe(ret.getAbsolutePath())+" ("+propertyName(PROPERTY_DATA_STORE)+") isn't a folder");
		}
		return ret;
	}

	/** The zone files in zoneDir (*.txt, not hidden); null if there is no such folder. */
	private FileSource [] getZoneFiles() throws IOException {
		if( !zoneDir.isDirectory() ) {
			return null;
		}
		return zoneDir.listFiles(f -> f.getName().endsWith(".txt") && !f.getName().startsWith("."));
	}

	/** Zone file name -> stamp (see zoneStamp) for the zone files in zoneDir now. */
	private Map<String, Long> currentZoneFiles() {
		Map<String, Long> ret = new HashMap<String, Long>();
		FileSource [] list;
		try {
			list = zoneDir == null ? null : getZoneFiles();
		} catch(IOException e) {
			//  (as no files: the reload this makes says why)
			list = null;
		}
		if( list != null ) {
			ZoneSet cur = zoneSet;
			for(FileSource f : list) {
				ret.put(f.getName(), zoneStamp(DnsFiles.lastModified(f), cur.byFile.get(f.getName())));
			}
		}
		return ret;
	}

	/**
	 * A zone file's timestamp combined with those of the files it reads with
	 * $INCLUDE, so editing an included file reloads the zone.
	 */
	static long zoneStamp(long modified, Zone z) {
		long ret = modified;
		if( z != null ) {
			for(FileSource inc : z.getIncludedFiles()) {
				ret = ret*31 + DnsFiles.lastModified(inc);
			}
		}
		return ret;
	}

	/**
	 * @return true if a zone file was added, removed or modified since the last
	 * load attempt. A file that failed to load does not cause another reload
	 * until it changes (it used to trigger a full reload every maintenance round).
	 */
	boolean shouldReloadZones() {
		Map<String, Long> seen = lastSeenZoneFiles;
		if( zoneDir == null || seen == null ) {
			return true;
		}
		return !currentZoneFiles().equals(seen) || dnssecKeysChanged() || listChanged() || sharedZoneChanged();
	}

	/**
	 * Load (or reload) all zones from zoneDir and publish them atomically.
	 * <ul>
	 * <li>Files whose timestamp has not changed reuse the Zone already loaded.</li>
	 * <li>If a changed file fails to parse, the previous version of that zone
	 *     is kept (logged); a new file that fails is skipped (logged).</li>
	 * <li>If the default zone can't be found the new set is not published:
	 *     the server keeps serving the previous zones and an IOException is thrown.</li>
	 * </ul>
	 */
	synchronized void loadZones() throws IOException {
		String dirName = getProperty(PROP_ZONE_DIR,"zones");
		log("Loading zonez "+PROP_ZONE_DIR+"= "+dirName);
		zoneDir = file(dirName).getCanonicalFile();

		Map<String, Long> seen = new HashMap<String, Long>();
		reloadDnssecKeys();
		ListedDomains ld = readListedDomains();
		//  a server with its own source of domains can start with nothing in its zone folder
		boolean hasDomains = ld != null;
		if( hasDomains && !zoneDir.exists() && !zoneDir.mkdirs() ) {
			logError("Can't make the zone folder "+zoneDir);
		}
		if( zoneSet == ZoneSet.EMPTY ) {
			//  only when starting: a file that goes missing while running is an error, not replaced
			makeDefaultRecords(hasDomains);
		}
		readSharedZone();
		if( getProperty(PROP_DEFAULT_ZONE,null) != null && !primaryDomainNoted ) {
			primaryDomainNoted = true;
			log(PROP_DEFAULT_ZONE+" is no longer used and can be removed");
		}
		try {
			if( !zoneDir.exists() ) {
				throw new IOException("The zone folder "+zoneDir+" ("+PROP_ZONE_DIR+") doesn't exist");
			}
			FileSource [] list = getZoneFiles();
			if( list == null || list.length == 0 ) {
				//  Only secondary zones (served, SERVFAIL until then, from the first transfer on), or only
				//  domains with no zone file of their own, are fine
				if( secondaries == null && !hasDomains ) {
					throw new IOException("No domain to serve: there is no zone file (<domain>.txt) in "+zoneDir+" ("+PROP_ZONE_DIR+"), and no user registry or domain list");
				}
				list = new FileSource[0];
			}

			ZoneSet old = zoneSet;
			Map<String, Long> oldSeen = lastSeenZoneFiles;
			Map<String, Zone> zones = new HashMap<String, Zone>();
			Map<String, Zone> byFile = new HashMap<String, Zone>();

			for(FileSource file : list) {
				String fileName = file.getName();
				//  Read the timestamp before the file so an edit made while we
				//  read it triggers another reload.
				long modified = DnsFiles.lastModified(file);

				Zone prev = old.byFile.get(fileName);
				Long prevModified = oldSeen == null ? null : oldSeen.get(fileName);
				Zone z = null;
				if( prev != null && prevModified != null && prevModified.longValue() == zoneStamp(modified, prev) ) {
					//  (its own records: the inherited ones are added again below, the shared zone may have changed)
					z = prev.getOwn();
				} else {
					try {
						z = new Zone(file);
						log("Adding Zone "+z.getName()+(z.getInheritFrom() == null ? "" : ", inheriting from "+z.getInheritFrom()));
						zoneErrors.remove(fileName);
					} catch (Throwable e) {
						zoneErrors.put(fileName, String.valueOf(e.getMessage()));
						if( prev != null ) {
							logError("Error loading zone from "+file+", still serving the previous version",e);
							z = prev.getOwn();
						} else {
							logError("Error loading zone from "+file,e);
						}
					}
				}

				//  The stamp uses the $INCLUDE files of the version now in use
				seen.put(fileName, zoneStamp(modified, z != null ? z : prev));
				if( z != null ) {
					byFile.put(fileName, z);
					Zone dup = zones.put(z.getName().toLowerCase(),z);
					if( dup != null && dup != z ) {
						logError("Zone "+z.getName()+" is defined by more than one file, using "+file);
					}
				}
			}

			//  The listed domains with no zone of their own: zones inheriting the shared zone, with no file
			List<Zone> virtual = listedDomainZones(ld, zones);

			//  DNSSEC: sign the zones that have keys (a zone whose data and keys
			//  did not change keeps its signatures)
			Map<String, Zone> unsignedByName = new HashMap<String, Zone>();
			for(Map.Entry<String, Zone> e : zones.entrySet()) {
				unsignedByName.put(e.getKey(), e.getValue().getUnsigned());
			}
			for(Map.Entry<String, Zone> e : new ArrayList<Map.Entry<String, Zone>>(byFile.entrySet())) {
				Zone loaded = e.getValue();
				if( loaded.getInheritFrom() != null ) {
					//  built from the shared zone below (and not signed)
					continue;
				}
				Zone served = prepareZone(loaded, old.byFile.get(e.getKey()), false, unsignedByName);
				if( served != loaded ) {
					e.setValue(served);
					String k = loaded.getName().toLowerCase();
					if( zones.get(k) == loaded ) {
						zones.put(k, served);
					}
				}
			}
			//  $INHERIT: each such zone gets the shared zone's records too (after the zones without $INHERIT are signed);
			//  the errors about inheriting are found again
			zoneErrors.keySet().removeIf(k -> k.startsWith("zone "));
			for(Map.Entry<String, Zone> e : new ArrayList<Map.Entry<String, Zone>>(byFile.entrySet())) {
				Zone loaded = e.getValue();
				if( loaded.getInheritFrom() != null ) {
					Zone served = withInherited(loaded, zones);
					e.setValue(served);
					String k = loaded.getName().toLowerCase();
					if( zones.get(k) == loaded ) {
						zones.put(k, served);
					}
				}
			}

			for(Zone v : virtual) {
				zones.put(v.getName().toLowerCase(), withInherited(v, zones));
			}

			//  The catalog zone (RFC 9432) listing the zones we are the primary for
			makeCatalogZone(zones);

			//  Publish everything at once
			zoneSet = new ZoneSet(Collections.unmodifiableMap(zones), Collections.unmodifiableMap(byFile));
			for(String k : new ArrayList<String>(zoneErrors.keySet())) {
				if( k.endsWith(".txt") && !seen.containsKey(k) ) {
					zoneErrors.remove(k);
				}
			}

			//  A serial that went down (an edited zone file, or a zone that stopped inheriting) looks
			//  older to the secondaries: they keep the zone they have
			for(Zone z : zones.values()) {
				Zone before = old.zones.get(z.getName().toLowerCase());
				if( before != null && serialBefore(z.getSoa().getSerial(), before.getSoa().getSerial()) ) {
					logError("Zone "+z.getName()+": its serial went down, from "+Integer.toUnsignedString(before.getSoa().getSerial())
							+" to "+Integer.toUnsignedString(z.getSoa().getSerial())+"; secondaries won't transfer it. Raise the serial in its zone file"
							+(z.isInherited() || before.isInherited() ? " (an inheriting zone serves its own serial plus the shared zone's)" : ""));
				}
			}
			//  NOTIFY secondaries about new zones and changed serials (RFC 1996)
			ZoneNotifier n = notifier;
			if( n != null ) {
				for(Zone z : zones.values()) {
					Zone before = old.zones.get(z.getName().toLowerCase());
					if( before == null || before.getSoa().getSerial() != z.getSoa().getSerial() ) {
						n.notifyZone(z);
					}
				}
			}
		} finally {
			//  Remember what we looked at, even on failure, so we only try again when something changes
			lastSeenZoneFiles = seen;
		}
	}

	/**
	 * The listed domains (parley.dns.domainList) read again if they changed, or null when no list
	 * is set. A list that can't be read keeps the domains read last (the error is in the zone errors).
	 */
	private ListedDomains readListedDomains() {
		reportAuthorizations = !"false".equalsIgnoreCase(getProperty(PROP_REPORT_AUTHORIZATIONS, "true").trim());
		String cls = getProperty(PROP_DOMAIN_LIST, null);
		String file = getProperty(PROP_DOMAIN_LIST+"."+PropertiesDomainList.FILE, null);
		//  The system's domains are the user registry's. A list class named in the settings is still used, as is
		//  the list file where there is no registry. A secondary's domains come from its primary.
		UserRegistry registry = blank(cls) && secondaries == null ? getUserRegistry() : null;
		if( registry != null ) {
			return readRegistryDomains(registry, file);
		}
		if( blank(cls) && blank(file) ) {
			listedDomains = null;
			zoneErrors.remove("domain list");
			return null;
		}
		String c = blank(cls) ? PropertiesDomainList.class.getName() : cls.trim();
		String settings = c+" "+file;
		ListedDomains ld = listedDomains;
		try {
			if( ld == null || !ld.getSettings().equals(settings) ) {
				IDomainList list;
				if( c.equals(PropertiesDomainList.class.getName()) ) {
					//  its file is on the server's file system (initialize would take the default one)
					if( blank(file) ) {
						throw new IOException(PropertiesDomainList.class.getSimpleName()+": the setting '"+PropertiesDomainList.FILE+"' (the properties file) is not set");
					}
					String key = getProperty(PROP_DOMAIN_LIST+"."+PropertiesDomainList.KEY, null);
					list = new PropertiesDomainList(file(file), blank(key) ? null : key.trim());
				} else {
					list = (IDomainList)Class.forName(c).getDeclaredConstructor().newInstance();
					list.initialize(k -> getProperty(PROP_DOMAIN_LIST+"."+k, null));
				}
				ld = new ListedDomains(list, settings);
				listedDomains = ld;
				log(PROP_DOMAIN_LIST+"="+list+": domains "+ld.domains());
			} else if( ld.reloadIfChanged() ) {
				log(PROP_DOMAIN_LIST+"="+ld.getList()+": domains "+ld.domains());
			}
			zoneErrors.remove("domain list");
		} catch(Exception e) {
			zoneErrors.put("domain list", String.valueOf(e.getMessage()));
			logError(PROP_DOMAIN_LIST+": "+e.getMessage()+(ld == null ? "" : "; serving the domains read last"));
		}
		zoneErrors.keySet().removeIf(k -> k.startsWith("domain list: "));
		if( ld != null && ld.getList() instanceof PropertiesDomainList ) {
			for(String e : ((PropertiesDomainList)ld.getList()).getErrors()) {
				zoneErrors.put("domain list: "+e, e);
				logError(PROP_DOMAIN_LIST+": "+e);
			}
		}
		return ld;
	}

	/** The user registry's domains as the listed domains; what was read last when it can't be read. */
	private ListedDomains readRegistryDomains(UserRegistry registry, String listFile) {
		ListedDomains ld = listedDomains;
		try {
			if( ld == null || !(ld.getList() instanceof RegistryDomainList)
					|| ((RegistryDomainList)ld.getList()).getRegistry() != registry ) {
				ld = new ListedDomains(new RegistryDomainList(registry), "registry");
				listedDomains = ld;
				log("Domains from the user registry: "+ld.domains());
				if( !blank(listFile) ) {
					log(PROP_DOMAIN_LIST+".file isn't used: the domains are the user registry's");
				}
			} else if( ld.reloadIfChanged() ) {
				log("Domains from the user registry: "+ld.domains());
			}
			zoneErrors.remove("domain list");
		} catch(DomainListUnavailableException e) {
			zoneErrors.put("domain list", String.valueOf(e.getMessage()));
			logError(e.getMessage()+(ld == null ? "" : "; serving the domains read last"));
		}
		return ld;
	}

	/**
	 * Make the default records file (parley.dns.sharedZone) when it isn't there, so there is one to edit
	 * without making it by hand: an SOA and an NS record, which every domain takes under its own name.
	 * With no setting it is made only for a server that has domains of its own to serve.
	 */
	private void makeDefaultRecords(boolean hasDomains) {
		String name = getProperty(PROP_SHARED_ZONE, null);
		if( blank(name) && (!hasDomains || store == null) ) {
			return;
		}
		try {
			FileSource f = file(blank(name) ? DEFAULT_SHARED_ZONE : name);
			if( f.exists() ) {
				return;
			}
			//  Not where one has been before: a blank file in its place would take the records
			//  away from the domains that use it
			FileSource previous = DnsFiles.sibling(f, ".previous");
			if( previous != null && previous.exists() || hasInheritingZone() ) {
				logError("The default records file "+f+" is missing: put it back"
						+(previous != null && previous.exists() ? " (the version before the last change is "+previous+")" : ""));
				return;
			}
			FileSource dir = f.getParentFile();
			if( dir != null && !dir.exists() ) {
				dir.mkdirs();
			}
			try(OutputStream out = f.getOutputStream()) {
				out.write(("; Default records: every domain has these, under its own name, unless switched off\n"
						+"$TTL 3600\n"
						+"@\tIN\tSOA\tns1 hostmaster ( 1 3600 1800 1209600 300 )\n"
						+"@\tIN\tNS\tns1\n").getBytes(java.nio.charset.StandardCharsets.UTF_8));
			}
			log("Made the default records file "+f);
		} catch(IOException e) {
			logError("Can't make the default records file: "+e.getMessage());
		}
	}

	/** Whether any zone file in the zone folder takes the default records ($INHERIT) */
	private boolean hasInheritingZone() throws IOException {
		FileSource [] list = zoneDir.exists() ? getZoneFiles() : null;
		if( list != null ) {
			for(FileSource z : list) {
				try(BufferedReader in = new BufferedReader(new InputStreamReader(z.getInputStream(), java.nio.charset.StandardCharsets.UTF_8))) {
					for(String line = in.readLine(); line != null; line = in.readLine()) {
						if( line.trim().toUpperCase(java.util.Locale.ROOT).startsWith("$INHERIT") ) {
							return true;
						}
					}
				}
			}
		}
		return false;
	}

	/** The default records' file name: the setting, or when there is none, the file made here if it is there */
	private String sharedZoneName() {
		String name = getProperty(PROP_SHARED_ZONE, null);
		//  (with no data store there is no place for a file nobody named)
		if( !blank(name) || listedDomains == null || store == null ) {
			return name;
		}
		return DEFAULT_SHARED_ZONE;
	}

	/** Whether the listed domains changed (reading them again if so); false if they can't be read. */
	private boolean listChanged() {
		ListedDomains ld = listedDomains;
		if( ld == null ) {
			return false;
		}
		try {
			return ld.reloadIfChanged();
		} catch(Exception e) {
			//  (loadZones reports it when something else makes it run)
			return false;
		}
	}

	/** The shared zone (parley.dns.sharedZone) read again if it changed, or null when not set. */
	private SharedZone readSharedZone() {
		String name = sharedZoneName();
		if( blank(name) ) {
			sharedZone = null;
			zoneErrors.remove("shared zone");
			return null;
		}
		FileSource f;
		try {
			f = file(name);
		} catch(IOException e) {
			zoneErrors.put("shared zone", String.valueOf(e.getMessage()));
			logError(PROP_SHARED_ZONE+": "+e.getMessage());
			return sharedZone;
		}
		SharedZone sz = sharedZone;
		if( sz == null || !sz.getFile().equals(f) ) {
			sz = new SharedZone(f);
			sharedZone = sz;
		}
		try {
			if( sz.read() ) {
				log(PROP_SHARED_ZONE+"="+f+" read");
				for(String w : sz.getWarnings()) {
					logError(w);
				}
			}
			zoneErrors.remove("shared zone");
		} catch(IOException e) {
			zoneErrors.put("shared zone", String.valueOf(e.getMessage()));
			logError(e.getMessage()+(sz.isReady() ? "; serving the version read last" : ""));
		}
		return sz;
	}

	private boolean sharedZoneChanged() {
		SharedZone sz = sharedZone;
		return sz != null && sz.changed();
	}

	private static boolean blank(String s) {
		return s == null || s.trim().isEmpty();
	}

	/**
	 * Add the catalog zone (parley.dns.catalogZone on a primary): a zone listing the zones in
	 * <code>zones</code> that this server is the primary for (not the catalog itself, and not the secondary zones).
	 * Its serial is the time (in seconds) the list last changed, kept in <code>.&lt;catalog&gt;.catalog</code> beside
	 * the zone files, so it only goes up and is the same after a restart. A catalog that can't be made
	 * is left out and the reason is in the zone errors; the other zones are served as before.
	 */
	private void makeCatalogZone(Map<String, Zone> zones) {
		String name = catalogZoneName;
		zoneErrors.remove("catalog zone");
		if( name == null ) {
			return;
		}
		try {
			if( zones.containsKey(name) ) {
				throw new IOException("There is a zone file for "+name+": the catalog zone is made by the server, so it can't have one");
			}
			SecondaryZones sec = secondaries;
			java.util.TreeSet<String> members = new java.util.TreeSet<String>();
			for(String k : zones.keySet()) {
				if( sec == null || sec.get(k) == null ) {
					members.add(k);
				}
			}
			FileSource state = zoneDir.getChild("."+name+".catalog");
			int serial = catalogSerial(state, members);
			zones.put(name, new Zone(zoneDir.getChild(name+".txt"), CatalogZone.text(members, serial)));
		} catch(IOException | RuntimeException e) {
			zoneErrors.put("catalog zone", String.valueOf(e.getMessage()));
			logError("Can't make the catalog zone "+name, e);
		}
	}

	/** The catalog's serial: the one kept while the members are the same, else the time now (always above the last). */
	private int catalogSerial(FileSource state, java.util.Set<String> members) throws IOException {
		long last = -1;
		java.util.Set<String> before = new java.util.TreeSet<String>();
		if( state.exists() ) {
			try(java.io.BufferedReader r = new java.io.BufferedReader(new java.io.InputStreamReader(state.getInputStream(), java.nio.charset.StandardCharsets.UTF_8))) {
				last = Long.parseLong(r.readLine().trim());
				for(String l = r.readLine(); l != null; l = r.readLine()) {
					if( !l.trim().isEmpty() ) {
						before.add(l.trim());
					}
				}
			} catch(NumberFormatException | NullPointerException e) {
				last = -1;
				before.clear();
			}
		}
		if( last >= 0 && before.equals(members) ) {
			return (int)last;
		}
		long next = Math.max(System.currentTimeMillis()/1000, last < 0 ? 0 : (last & 0xffffffffL)+1);
		StringBuilder b = new StringBuilder().append(next).append('\n');
		for(String m : members) {
			b.append(m).append('\n');
		}
		try(java.io.OutputStream out = state.getOutputStream()) {
			out.write(b.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
		}
		log("The catalog zone's list of zones changed: serial "+next+", "+members.size()+" zones");
		return (int)next;
	}

	/**
	 * The zones of the listed domains with no zone of their own: each inherits the shared zone and
	 * has an SOA like its, serial 1, as {@link SharedZoneText#inheritingZone(String, String, FileSource)} gives;
	 * no file is written until one of its records is changed.
	 */
	private List<Zone> listedDomainZones(ListedDomains ld, Map<String, Zone> zones) {
		zoneErrors.keySet().removeIf(k -> k.startsWith("listed domain "));
		List<Zone> ret = new ArrayList<Zone>();
		if( ld == null || ld.domains().isEmpty() ) {
			return ret;
		}
		//  only the listed domains with no zone of their own need the shared zone
		List<String> missing = new ArrayList<String>();
		for(String d : ld.domains()) {
			if( !zones.containsKey(d) ) {
				missing.add(d);
			}
		}
		if( missing.isEmpty() ) {
			return ret;
		}
		SharedZone sz = sharedZone;
		if( sz == null || !sz.isReady() ) {
			String why = "the listed domains with no zone file "+missing+" aren't served: "+(sz == null ? PROP_SHARED_ZONE+" is not set" : "the shared zone can't be read");
			zoneErrors.put("listed domain "+missing, why);
			logError(why);
			return ret;
		}
		for(String d : missing) {
			try {
				Zone v = new Zone(zoneDir.getChild(d+".txt"), Zone.inheritingText(d, sz.under(d, zoneDir).getSoa()));
				zones.put(d, v);
				ret.add(v);
			} catch(IOException | RuntimeException e) {
				zoneErrors.put("listed domain "+d, String.valueOf(e.getMessage()));
				logError("Can't serve the listed domain "+d, e);
			}
		}
		return ret;
	}

	/**
	 * A DMARC report authorization of a listed domain, at a name the zone has no records at: only
	 * when it is on ({@link #PROP_REPORT_AUTHORIZATIONS}) and the domain's DMARC record sends its
	 * reports to an address in the master zone's domain.
	 */
	private List<RR> listedRecords(String target, Zone zone) {
		ListedDomains ld = listedDomains;
		if( ld == null || !reportAuthorizations ) {
			return null;
		}
		String t = stripDot(target).toLowerCase(java.util.Locale.ROOT);
		String apex = stripDot(zone.getName()).toLowerCase(java.util.Locale.ROOT);
		int at = t.indexOf(ListedDomains.REPORT);
		if( at <= 0 ) {
			return null;
		}
		String master = t.substring(at+ListedDomains.REPORT.length());
		if( !ListedDomains.sameOrganization(master, apex) ) {
			return null;
		}
		String text = ld.txt(t, master);
		if( text == null || !ListedDomains.reportsTo(dmarcRecords(t.substring(0, at)), master) ) {
			return null;
		}
		us.bringardner.parley.dns.Txt txt = new us.bringardner.parley.dns.Txt(stripDot(target));
		txt.setText(text);
		txt.setTTL(zone.getSoa().getMinimum() > 0 ? Math.max(300, zone.getSoa().getMinimum()) : 3600);
		List<RR> ret = new ArrayList<RR>();
		ret.add(txt);
		return ret;
	}

	private boolean listedNamesBelow(String target, Zone zone) {
		ListedDomains ld = listedDomains;
		if( ld == null || !reportAuthorizations ) {
			return false;
		}
		//  the address domain the name could be part of: the name itself after _report._dmarc, or after _dmarc
		String t = stripDot(target).toLowerCase(java.util.Locale.ROOT);
		List<String> masters = new ArrayList<String>();
		int at = t.indexOf("_report._dmarc.");
		if( at >= 0 ) {
			masters.add(t.substring(at+"_report._dmarc.".length()));
		} else if( t.startsWith("_dmarc.") ) {
			masters.add(t.substring("_dmarc.".length()));
		}
		for(String master : masters) {
			if( ListedDomains.sameOrganization(master, stripDot(zone.getName()).toLowerCase(java.util.Locale.ROOT)) ) {
				for(String d : ld.domains()) {
					if( !ListedDomains.sameOrganization(d, master) && (d+ListedDomains.REPORT+master).endsWith("."+t)
							&& ListedDomains.reportsTo(dmarcRecords(d), master) ) {
						return true;
					}
				}
			}
		}
		return false;
	}

	/** The text of the TXT records this server serves at _dmarc.DOMAIN (from whichever zone serves it). */
	private List<String> dmarcRecords(String domain) {
		List<String> ret = new ArrayList<String>();
		String name = "_dmarc."+domain;
		Zone z = null;
		for(Name n = new Name(name); n != null && (z = getZone(n.toString())) == null; ) {
			n = n.getParentName();
		}
		if( z == null ) {
			return ret;
		}
		List<RR> list = z.getMatchingRRs(name);
		if( list != null ) {
			for(RR rr : list) {
				if( rr instanceof us.bringardner.parley.dns.Txt ) {
					ret.add(((us.bringardner.parley.dns.Txt)rr).getText());
				}
			}
		}
		return ret;
	}

	/** The shared zone (parley.dns.sharedZone), or null when it isn't set. */
	SharedZone getSharedZone() {
		return sharedZone;
	}

	/** The listed domains (lower case), or an empty set when no list is set. */
	public java.util.Set<String> getListedDomains() {
		ListedDomains ld = listedDomains;
		return ld == null ? java.util.Collections.<String>emptySet() : ld.domains();
	}

	/**
	 * Write the zone file of a listed domain's zone (it had none), so a change to its records can be
	 * journaled beside it. From then on it is a zone with a file like any other.
	 */
	private void writeZoneFile(Zone own) throws IOException {
		FileSource file = own.getMasterFile();
		if( file.exists() ) {
			return;
		}
		FileSource journal = own.getJournalFile();
		if( journal.exists() ) {
			//  It would be replayed into the zone (an earlier zone of this name)
			throw new IOException("An old journal of the zone is there: "+journal+"; move it away first");
		}
		FileSource dir = file.getParentFile();
		FileSourceFactory factory = dir.getFileSourceFactory();
		FileSource tmp = factory.createTempFile("."+file.getName(), ".tmp", dir);
		try {
			try(OutputStream out = tmp.getOutputStream()) {
				out.write(own.getVirtualText().getBytes(java.nio.charset.StandardCharsets.UTF_8));
			}
			//  A link appears whole and fails if the file is there by now (a file system that
			//  can't make links says so: there is no other way to write it whole)
			try {
				factory.createLink(file, tmp);
			} catch(IOException e) {
				if( !file.exists() ) {
					throw e;
				}
				//  written meanwhile
			}
			if( !file.exists() ) {
				//  (a factory may return without linking files it doesn't know)
				throw new IOException("Can't write the zone file "+file+": the file system made no link to "+tmp);
			}
		} finally {
			try {
				tmp.delete();
			} catch(IOException e) {
				logError("Can't delete "+tmp, e);
			}
		}
		log("Wrote the zone file of the listed domain "+own.getName()+": "+file);
	}

	/**
	 * 
	 * Creation date: (8/26/2001 12:39:33 PM)
	 * @param args java.lang.String[]
	 */
	public static void main(String[] args) throws Exception {
		//  Log dead threads; on a JVM error (e.g. OutOfMemoryError) stop the
		//  process so a supervisor restarts it (see FatalErrorHandler)
		us.bringardner.parley.net.FatalErrorHandler.install(!"false".equalsIgnoreCase(
				System.getProperty(PROP_EXIT_ON_FATAL_ERROR,"true").trim()));

		//  The DNS server alone in this process (parley-net's ServerMain.run): its settings are
		//  the environment, the command line and the file parley.dns.configFile names. Its management bean is on the platform MBean server
		//  (us.bringardner.parley:type=Dns,name=dns).
		javax.management.MBeanServer mbeans = java.lang.management.ManagementFactory.getPlatformMBeanServer();
		us.bringardner.parley.net.server.ServerMain.run("DnsServer", args,
				() -> java.util.Collections.singletonList(service(new DnsServer(), "DNS server", bean -> {
					javax.management.ObjectName n = new javax.management.ObjectName("us.bringardner.parley:type=Dns,name=dns");
					mbeans.registerMBean(bean, n);
					return n;
				}, n -> {
					try {
						mbeans.unregisterMBean(n);
					} catch (javax.management.JMException e) {
						// gone already
					}
				})));
	}

	/** Registers the management bean it is given; returns its name. */
	@FunctionalInterface
	public interface ManagementRegistrar {
		javax.management.ObjectName register(Object bean) throws javax.management.JMException;
	}

	/** The page for this server's zones and records, see {@link DnsWebInterface} */
	@Override
	public us.bringardner.parley.net.server.WebInterface getWebInterface() {
		return new DnsWebInterface(this);
	}

	/**
	 * DNS records another server hands over (label {@code dns.record}), see {@link DnsRecordRequests}. None on a server
	 * that gets zones from a primary: records are changed there.
	 */
	@Override
	public us.bringardner.parley.net.server.AdminRequestConsumer getAdminRequestConsumer() {
		return secondaries == null ? new DnsRecordRequests(this) : null;
	}

	/** The management bean ({@link DnsServerMXBean}) for this server, to register with any MBean server */
	public Object managementBean() throws javax.management.NotCompliantMBeanException {
		return new javax.management.StandardMBean(new DnsServerManagement(this), DnsServerMXBean.class, true);
	}

	/**
	 * The DNS server as a service of main() or of an application that runs servers:
	 * started and stopped by it, with its management bean registered while it runs.
	 * <p>
	 * The DNS server keeps some state per JVM (the shutdown flag, the TCP listener), so one runs in a
	 * JVM at a time; it can be stopped and started again.
	 * @param register registers the management bean (null: none)
	 * @param unregister unregisters it when the server stops
	 */
	public static us.bringardner.parley.net.server.ServerMain.Service service(DnsServer svr, String name,
			ManagementRegistrar register, java.util.function.Consumer<javax.management.ObjectName> unregister) {
		final javax.management.ObjectName[] bean = new javax.management.ObjectName[1];
		Runnable unregisterBean = () -> {
			javax.management.ObjectName n;
			synchronized(bean) {
				n = bean[0];
				bean[0] = null;
			}
			if( n != null && unregister != null ) {
				unregister.accept(n);
			}
		};
		return new us.bringardner.parley.net.server.ServerMain.Service() {
			@Override
			public String name() {
				return name;
			}

			@Override
			public void startAndWait(long timeoutMillis) throws IOException {
				//  (a server stopped before in this JVM left the flag set)
				setShutdown(false);
				svr.loadSettings();
				svr.start(true);
				try {
					svr.awaitStarted(timeoutMillis);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					throw new IOException("Interrupted while the DNS server started", e);
				}
				if( register != null ) {
					try {
						javax.management.ObjectName n = register.register(svr.managementBean());
						synchronized(bean) {
							bean[0] = n;
						}
					} catch (javax.management.JMException | RuntimeException e) {
						svr.logError("Can't register the DNS server's management bean; it runs without it", e);
					}
				}
			}

			@Override
			public int port() {
				int p = svr.getTcpPort();
				return p > 0 ? p : svr.getIntProperty(PROP_PORT, Message.DNSPORT);
			}

			@Override
			public void stop(long timeoutMillis) throws InterruptedException {
				try {
					svr.stopAndWait(timeoutMillis);
				} finally {
					unregisterBean.run();
				}
			}

			@Override
			public void awaitStop() throws InterruptedException {
				while( svr.isRunning() ) {
					Thread.sleep(1000);
				}
				unregisterBean.run();
			}
		};
	}

	public List<Message> query(QueryData req) {
		List<Message> ret = new ArrayList<Message>();		
		/* RFC 1034 Section 4.3.2. Algorithm
		1. Set or clear the value of recursion available in the response
			depending on whether the name server is willing to provide
			recursive service.  If recursive service is available and
			requested via the RD bit in the query, go to step 5,
			otherwise step 2.
		 */

		Message reqMsg = req.getMessage();
		Header hdr = reqMsg.getHeader().copy();	
		hdr.setRA(recursionAvailable);
		hdr.setAA(false);


		if( !reqMsg.isQuery() ) {
			//  A response (QR=1) is never answered (RFC 1035 4.1.1). It used to
			//  get a REFUSED reply, so a spoofed response sent to two servers
			//  could bounce between them.
			final int qr = reqMsg.getQuestionCount();
			log(() -> "Ignored a response (QR=1, "+qr+" questions) from "+req.getClient());
		} else if( reqMsg.getQuestionCount() != 1 ) {
			ret.add(questionCountError(req, hdr));
		} else if( hdr.getOPCODE() == DNS.UPDATE ) {
			ret.add(update(req, hdr));
		} else if( hdr.getOPCODE() == DNS.NOTIFY && secondaries != null ) {
			ret.add(notified(req, hdr, secondaries));
		} else if( hdr.getOPCODE() != DNS.QUERY ) {
			//  NOTIFY, UPDATE, IQUERY, STATUS...: NOTIMP (RFC 1035 4.1.1,
			//  RFC 2136 2.2). They used to be answered as ordinary queries, so
			//  e.g. nsupdate was told NOERROR and assumed its update was made.
			Message  retMsg = new Message();
			retMsg.setHeader(hdr);
			retMsg.setMessageTypeResponse();
			for(Section s : reqMsg.getQuestion()) {
				retMsg.setQuestion(s);
			}
			retMsg.setResponseCodeNotImplemented();
			ret.add(retMsg);
		} else {
			List<Section> v = reqMsg.getQuestion();
			for(Section s : v) {
				/* RFC 1034 Section 4.3.2. Algorithm
					2. Search the available zones for the zone which is the nearest
						ancestor to QNAME.  If such a zone is found, go to step 3,
	 					otherwise step 4.
				 */
				Message  retMsg = new Message();
				retMsg.setHeader(hdr);
				retMsg.setResponseCodeNoError();
				retMsg.setMessageTypeResponse();
				retMsg.setQuestion(s);
				SecondaryZones sec = secondaries;
				if( sec != null && sec.isUnavailable(s.getName()) ) {
					//  A secondary zone not transferred yet, or expired: not served
					final SecondaryZones.Entry e = sec.find(s.getName());
					log(() -> "Query for "+s.getName()+" from "+req.getClient()+": SERVFAIL, the secondary zone "+e.getName()+" is "+e.getState());
					retMsg.setResponseCodeServerFailure();
					ret.add(retMsg);
					continue;
				}
				if( s.getType() == DNS.AXFR || s.getType() == DNS.IXFR ) {
					ret.addAll(zoneTransfer(req, s, retMsg));
					continue;
				}
				retMsg = step2(req,retMsg);
				if( retMsg != null && req.getCnameTarget() != null ) {
					retMsg = completeOutOfZoneCname(req, retMsg);
				}
				if( retMsg != null && req.getEdns().isDnssecOk() ) {
					//  DNSSEC records for the parts of the answer from signed zones
					DnssecResponder.apply(retMsg, s.getName(), s.getType(), n -> getZoneFor(new Name(n)));
				}
				ret.add(retMsg);
			}			
		}
		return ret;
	}


	//  Requests answered FORMERR because they did not have exactly one question
	private static final java.util.concurrent.atomic.AtomicLong questionCountErrors = new java.util.concurrent.atomic.AtomicLong();

	/** Requests answered FORMERR because QDCOUNT (ZOCOUNT for UPDATE) was not 1. */
	public static long getQuestionCountErrors() {
		return questionCountErrors.get();
	}

	/**
	 * FORMERR for a request that does not have exactly one question (RFC 9619;
	 * for UPDATE, one zone, RFC 2136 3.1.1). The response has no question
	 * section, so it is never bigger than a header (plus OPT / TSIG).
	 * <p>
	 * Every question used to get its own response, and each one answered the
	 * first question again: one 2 KB UDP packet with about 400 copies of a
	 * 5 byte question got about 400 responses (reflection amplification),
	 * or filled the resolver backlog in one go. A request without a question
	 * threw IndexOutOfBoundsException, logged with a stack trace each time.
	 */
	private Message questionCountError(QueryData req, Header hdr) {
		questionCountErrors.incrementAndGet();
		final int n = req.getMessage().getQuestionCount();
		log(() -> "FORMERR for a request with "+n+" questions from "+req.getClient());
		Message ret = new Message();
		ret.setHeader(hdr);
		ret.setMessageTypeResponse();
		ret.getHeader().setTC(false);
		ret.setResponseCodeFormatError();
		return ret;
	}


	/**
	 * Start what is DNS's own (zones, UDP, resolver, maintenance), then run the TCP side
	 * ({@link ParleyServer#run()}) until the server is stopped.
	 */
	@Override
	public void run() {
		//  A failure to start is reported to awaitStarted() (main() turns it into
		//  the process exit code). This used to call System.exit() here when
		//  started stand-alone, which also ended any program or test run that
		//  embedded the server.
		try {
			startServices();
		} catch (Throwable e1) {
			failedToStart(new StartupException("Can't init server: "+e1, e1, -1));
			return;
		}
		if( isStopping() || isShutdown() ) {
			failedToStart(new StartupException("Stopped while starting", null, -2));
			return;
		}
		setState("Running");
		try {
			super.run();
		} finally {
			Throwable error = getStartupError();
			stopServices();
			if( error != null ) {
				startupFailure = new StartupException("Can't open the TCP port: "+error, error, -1);
				startLatch.countDown();
			}
			setState("Running Exit");
		}
	}

	/** Start everything but the TCP listener. */
	protected void startServices() throws IOException {
		initServer();
		startedAt = System.currentTimeMillis();
		startMaintenance();
	}

	/** Stop everything startServices() started. It does nothing when there is nothing to stop. */
	protected synchronized void stopServices() {
		java.util.concurrent.ScheduledExecutorService m = maintenance;
		stopMaintenance();
		try {
			if( m != null ) {
				//  a reload or re-sign in progress finishes first
				m.awaitTermination(10, TimeUnit.SECONDS);
			}
			if( servicesUp ) {
				servicesUp = false;
				closeListeners();
				ZoneNotifier n = notifier;
				if( n != null ) {
					n.shutdown();
				}
				SecondaryZones sec = secondaries;
				if( sec != null ) {
					sec.shutdown();
				}
				for(Thread w : workers) {
					w.join(5000);
				}
			}
			Resolver.shutDown();
		} catch(InterruptedException ie) {
			Thread.currentThread().interrupt();
		}
	}

	/** How often (ms) zone files and signatures are looked after */
	private volatile long maintenancePeriod = acceptTimeout;

	/** @param ms how often maintenance runs (applies when the server starts) */
	void setMaintenancePeriod(long ms) {
		maintenancePeriod = ms;
	}

	/**
	 * Zone file reloads and re-signing run on their own thread. They used to
	 * run in the admin port's accept loop, which caught only
	 * IOException from a reload: one RuntimeException ended the loop, and with
	 * it all reloading and re-signing, so signed zones went bogus when their
	 * signatures expired (round 4 #60, round 5 #87). Each step is now guarded.
	 */
	private void startMaintenance() {
		java.util.concurrent.ScheduledExecutorService m = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(
				new us.bringardner.parley.core.NamedThreadFactory("DnsMaintenance"));
		maintenance = m;
		m.scheduleWithFixedDelay(this::maintain, 0, Math.max(100, maintenancePeriod), java.util.concurrent.TimeUnit.MILLISECONDS);
	}

	private void stopMaintenance() {
		java.util.concurrent.ScheduledExecutorService m = maintenance;
		maintenance = null;
		if( m != null ) {
			m.shutdownNow();
		}
	}

	private interface MaintenanceStep {
		void run() throws Exception;
	}

	/** One maintenance step: an error is logged and the next step (and run) goes ahead. */
	private void guarded(String what, MaintenanceStep step) {
		try {
			step.run();
		} catch(VirtualMachineError e) {
			//  The scheduler would swallow it: report it like a dying thread (may halt the process)
			us.bringardner.parley.net.FatalErrorHandler.getInstance().uncaughtException(Thread.currentThread(), e);
		} catch(Throwable e) {
			logError("Error "+what, e);
		}
	}

	/** One round of maintenance (run on the maintenance thread). */
	void maintain() {
		guarded("reloading zones", () -> {
			if( shouldReloadZones() ) {
				loadZones();
			}
		});
		guarded("signing zones", () -> {
			resignDue(System.currentTimeMillis()/1000);
		});
		SecondaryZones sec = secondaries;
		if( sec != null ) {
			guarded("checking secondary zones", sec::maintain);
		}
	}

	/**
	 * Record why the server could not start, stop what initServer() had already
	 * started, and release awaitStarted().
	 */
	private void failedToStart(StartupException ex) {
		logError(ex.getMessage(), ex.getCause());
		setState("Failed to start");
		startupError = ex;
		try {
			stopServices();
		} catch(RuntimeException re) {
			logError("Error cleaning up after a failed start", re);
		} finally {
			startupFailure = ex;
			startLatch.countDown();
		}
	}

	/**
	 * Close the UDP socket. Its threads end when the socket is closed, without
	 * setting the (JVM wide) shutdown flag.
	 */
	private static void closeListeners() {
		java.net.DatagramSocket udp = UDPProsessor.getSock();
		if( udp != null ) {
			udp.close();
		}
	}

	/**
	 * 
	 * Creation date: (6/27/2003 6:40:02 AM)
	 * @param newDebug boolean
	 */
	public static void setDebug(boolean newDebug) {
		_debug = newDebug;
	}
	/**
	 * 
	 * Creation date: (6/27/2003 6:47:28 AM)
	 * @param newRa boolean
	 */
	public void setRecursionAvailable(boolean newRa) {
		recursionAvailable = newRa;
	}
	/**
	 * 
	 * Creation date: (6/16/2003 10:38:48 AM)
	 * @param newShutdown boolean
	 */
	public static void setShutdown(boolean newShutdown) {
		shutdown = newShutdown;
	}

	/**
	 * Start the server in its own thread. Use {@link #startAndWait(long)} or {@link #awaitStarted(long)} to
	 * wait until it is serving (or to learn why it could not start). It does nothing while the server runs.
	 */
	@Override
	public synchronized void start() {
		if( isAlive() ) {
			return;
		}
		//  (a server stopped before in this JVM left the flag set)
		setShutdown(false);
		//  initServer() does nothing while the processors of an earlier start are there
		UDPProcs = null;
		workers.clear();
		startupError = null;
		startupFailure = null;
		startLatch = new java.util.concurrent.CountDownLatch(1);
		setState("Started");
		super.start();
		Throwable error = getStartupError();
		if( error != null && !isAlive() ) {
			//  the settings can't be used: there is no thread to report it
			startupFailure = new StartupException(error.getMessage(), error, -1);
			startLatch.countDown();
		}
	}

	/**
	 * @param standAlone kept for compatibility; a failed start no longer exits the JVM
	 *   (main() does that, using awaitStarted()).
	 */
	public void start(boolean standAlone) {
		if( !isRunning() ) {
			this.standAlone = standAlone;
			start();
		}
	}

	/* RFC 1034 Section 4.3.2. Algorithm
	2. Search the available zones for the zone which is the nearest
		ancestor to QNAME.  If such a zone is found, go to step 3,
		otherwise step 4.
	 */


	private Message step2(QueryData query, Message ret) {

		Section question = query.getQuestion();
		//Section original=null;

		Zone zone = getZone(question);
		if( zone != null && question.getType() == DNS.DS && zone.isApex(question.getName()) ) {
			//  The DS of a zone we serve is in its parent (RFC 4035 3.1.4.1):
			//  answer from the parent zone if we serve that too
			Name parent = question.getNameAsName().getParentName();
			Zone p = parent == null ? null : getZoneFor(parent);
			if( p != null ) {
				zone = p;
			}
		}
		if( zone != null ) {
			ret.setAuthorityAnswerOn();
			ret = step3(query,ret,zone);

		} else {
			if( !recursionAvailable ) {
				//  Not our name and we don't recurse: REFUSED (RFC 8906 3.1.5).
				//  It used to be NXDOMAIN, claiming that names we are not
				//  authoritative for (e.g. google.com) don't exist.
				ret.setResponseCodeRefused();
			} else {
				ret = step4And5(query , ret);
			}
		}

		ret = step6(query,ret);

		return ret;
	}

	/** @return true if name is the apex of the zone we answer from (the zone's own name). */
	private boolean isZoneApex(String name, Zone zone) {
		return stripDot(name).equalsIgnoreCase(stripDot(zone.getName()));
	}

	/* RFC 1034
   3. Start matching down, label by label, in the zone.The
      matching process can terminate several ways:

         a. If the whole of QNAME is matched, we have found the
            node.

            If the data at the node is a CNAME, and QTYPE doesn't
            match CNAME, copy the CNAME RR into the answer section
            of the response, change QNAME to the canonical name in
            the CNAME RR, and go back to step 1.

            Otherwise, copy all RRs which match QTYPE into the
            answer section and go to step 6.

         b. If a match would take us out of the authoritative data,
            we have a referral.  This happens when we encounter a
            node with NS RRs marking cuts along the bottom of a
            zone.

            Copy the NS RRs for the subzone into the authority
            section of the reply.  Put whatever addresses are
            available into the additional section, using glue RRs
            if the addresses are not available from authoritative
            data or the cache.  Go to step 4.

         c. If at some label, a match is impossible (i.e., the
            corresponding label does not exist), look to see if a
            the "*" label exists.

            If the "*" label does not exist, check whether the name
            we are looking for is the original QNAME in the query

            or a name we have followed due to a CNAME.  If the name
            is original, set an authoritative name error in the
            response and exit.  Otherwise just exit.

            If the "*" label does exist, match RRs at that node
            against QTYPE.  If any match, copy them into the answer
            section, but set the owner of the RR to be QNAME, and
            not the node with the "*" label.  Go to step 6.

	 */
	/** The zone's SOA as the answer at its apex. */
	private static Soa soaFor(Zone zone, Name targetName) {
		return (Soa)zone.getSoa().copy();
	}

	private Message step3(QueryData query, Message ret, Zone zone)
	{

		boolean doNs = true;
		Section question = query.getQuestion();
		Name targetName = question.getNameAsName();
		String target = question.getName().toLowerCase();
		//System.out.println("Step3 "+target+" zone="+zone.getName());

		RR rr = null;
		int type = question.getType();
		int myType = 0;

		//  RFC 1034 4.3.2 step 3b: at or below a zone cut (NS records at a name
		//  below the apex) our data is not authoritative; answer with a
		//  referral. It used to answer NXDOMAIN for names below the cut, and
		//  an authoritative empty answer (A queries) at the cut itself.
		if( zoneCutReferrals ) {
			List<RR> cut = zone.findDelegation(target);
			if( cut != null && type == DNS.DS && cut.get(0).getName().equalsIgnoreCase(stripDot(target)) ) {
				//  DS records live in the parent, at the delegation (RFC 4035
				//  3.1.4.1): answer from here, not with a referral
				ret.setResponseCodeNoError();
				for(RR d : zone.exactRecords(target)) {
					if( d.getType() == DNS.DS ) {
						ret.addAnswer(d.copy());
					}
				}
				if( ret.getAnswerCount() == 0 ) {
					ret.addAuthority(zone.getNegativeSoa());
				}
				return ret;
			}
			if( cut != null ) {
				return referral(ret, zone, cut);
			}
		}

		//  In a signed zone only the apex has an SOA: other names get NODATA
		//  (validators reject the renamed SOA the default zone makes up)
		boolean signedName = zone.getSigned() != null && zone.contains(target);
		//  Only a zone apex (or a domain served by the default zone) has an SOA:
		//  other names get NODATA / NXDOMAIN with the SOA in the authority
		//  section. (Every name used to get an SOA named after itself, so a
		//  client looking for the zone of www.example.com, as nsupdate does,
		//  took www.example.com for a zone.)
		if( type == DNS.SOA && isZoneApex(target, zone) && !(signedName && !zone.isApex(target)) ) {
			Soa soa = zone.getSoa();
			ret.addAnswer(soaFor(zone, targetName));
			//  (MNAME and RNAME used to be swapped in Soa; see Soa.toByteArray)
			String dnsServer = soa.getMname();
			RR realrr = zone.getMatchingRR(dnsServer,DNS.A);
			if( realrr != null ) {
				ret.addAdditional(realrr);
			}

			return ret;
		}

		List<RR> list = zone.getMatchingRRs(targetName);
		if( list == null ) {
			//  A DMARC report authorization of a listed domain (parley.dns.domainList)
			list = listedRecords(target, zone);
		}
		//  ANY at the apex includes the SOA (the zone keeps it apart from the
		//  other records, so it was left out); the apex exists even when the
		//  SOA is its only record
		boolean apexAny = type == DNS.QTYPE_ALL && isZoneApex(target, zone);
		if( apexAny ) {
			ret.addAnswer(soaFor(zone, targetName));
			if( list == null ) {
				list = new ArrayList<RR>();
			}
		}
		//System.out.println(target+" list 2="+list1);
		if( list == null ) {
			//  We are authoritative for this zone and the name has no records.
			//  NXDOMAIN (RFC 1034 4.3.2 step 3c), unless it is an empty
			//  non-terminal (has names below it), which exists: NODATA.
			//  Either way the SOA goes in the authority section (RFC 2308 3).
			//  After a CNAME this also sets the final RCODE (RFC 6604).
			if( signedName ? zone.getSigned().isEmptyNonTerminal(target)
					: (zone.hasNamesBelow(target) || listedNamesBelow(target, zone) || isZoneApex(target, zone)) ) {
				//  (a name with only a wildcard below it exists too, RFC 4592 2.2.2; so does a
				//  zone apex, which has its SOA)
				ret.setResponseCodeNoError();
			} else {
				ret.setResponseCodeNameError();
			}
			ret.addAuthority(zone.getNegativeSoa());
		} else {

			//  Since we found the name it's not a name error even if we may not have the type
			ret.setResponseCodeNoError();
			//  A wildcard match (RFC 4592): the records get the query name as
			//  owner, however many labels the '*' stands for; in a signed zone the
			//  wildcard's NSEC is not part of the answer
			boolean fromWildcard = !list.isEmpty() && Zone.isFromWildcard(list.get(0), target);

			for(int i=0,sz=list.size(); i< sz; i++ ) {
				rr = (RR)list.get(i);
				if( fromWildcard && rr.getType() == DNS.NSEC ) {
					continue;
				}
				if( (myType=rr.getType()) == type || myType == DNS.CNAME || type == DNS.QTYPE_ALL)  {
					RR realrr = rr.copy();
					if( fromWildcard ) {
						realrr.setName(targetName.toString());
					}
					ret.addAnswer(realrr);

					switch (myType ) {
					case DNS.MX:
						//  Need to add more stuff
						Mx mx = (Mx)realrr;
						RR aa = zone.getMatchingRR(mx.getExchange(),DNS.A);
						if( aa != null ) {
							ret.addAdditional(aa);
						}
						break;

					case DNS.CNAME:
						if( type != DNS.CNAME) {
							//  Follow the CNAME (RFC 1034 4.3.2 step 3a), but never
							//  in a loop (a -> b -> a) or past MAX_CNAME_CHAIN,
							//  which used to recurse until StackOverflowError.
							String cname = ((Cname)realrr).getCname();
							if( query.followCname(cname) ) {
								Section next = new Section(cname,type,question.getDnsClass());
								if( isLocalName(next) ) {
									//  Chase it in our own zones; the request's question
									//  is restored afterwards (it used to stay changed).
									query.setQuestion(next);
									try {
										step2(query,ret);
									} finally {
										query.setQuestion(question);
									}
								} else {
									//  The chain leaves our zones: stop here. query()
									//  completes it through the resolver when recursion is
									//  available and desired, as ONE response. (It used to
									//  send the CNAME alone and then a second response for
									//  the target's question with the same ID.)
									query.setCnameTarget(next);
								}
							} else {
								logError("CNAME loop or chain too long at "+target+" -> "+cname
										+" (followed "+query.getCnameCount()+"), answering with the chain so far");
							}
						}
						break;
					case DNS.NS:

						Ns ns = (Ns)realrr;
						aa = zone.getMatchingRR(ns.getNs(),DNS.A);
						if( aa != null ) {
							ret.addAdditional(aa);
						}

						break;
					default :
						//  Nothing to do here
					}
				}  else if( myType == DNS.NS && type != DNS.A) {
					RR realrr = rr.copy();
					if( fromWildcard ) {
						realrr.setName(targetName.toString());
					}
					ret.addAuthority(realrr);
					Ns ns = (Ns)realrr;
					//  (a glue address from a wildcard comes back named after the server)
					RR aa = zone.getMatchingRR(ns.getNs(),DNS.A);
					if( aa != null ) {
						ret.addAdditional(aa.copy());
					}
				}
			}
		}



		//  NODATA at the zone apex: the loop above put the zone's own NS records
		//  in the authority section, which other resolvers read as a referral
		//  (to the same servers). RFC 2308 2.2: answer with the SOA instead.
		//  (NS records at any other name are a delegation and are kept.)
		if( ret.getAnswerCount() == 0 && ret.isResponseCodeNoError() && list != null
				&& isZoneApex(target, zone) ) {
			ret.getAuthority().clear();
			ret.getAdditional().clear();
		}

		if( doNs && ret.getNSCount() == 0 ) {
			if( ret.isResponseCodeNameError() ) {
				ret.addAuthority(zone.getNegativeSoa());
			} else {
				//  No ns records.  Add the domain info
				zone.setLocalInfo(ret);
			}
		}
		return ret;
	}

	/**
	 * A referral: the delegation's NS records in the authority section and
	 * the addresses we have for them (glue) in the additional section, not
	 * authoritative, NOERROR (RFC 1034 4.3.2 step 3b, RFC 1035 6.2.6).
	 * After a CNAME from our own data the answer section is kept (and so is
	 * AA, which covers the CNAME).
	 */
	private Message referral(Message ret, Zone zone, List<RR> cut) {
		if( ret.getAnswerCount() == 0 ) {
			ret.getHeader().setAA(false);
		}
		ret.setResponseCodeNoError();
		for(RR rr : cut) {
			ret.addAuthority(rr.copy());
		}
		for(RR rr : cut) {
			String host = ((Ns)rr).getNs();
			for(int t : new int[] {DNS.A, DNS.AAAA}) {
				//  (an address from a wildcard comes back named after the host)
				RR glue = zone.getMatchingRR(host, t);
				if( glue != null ) {
					ret.addAdditional(glue.copy());
				}
			}
		}
		return ret;
	}

	/*

   4. Start matching down in the cache.  If QNAME is found in the
      cache, copy all RRs attached to it that match QTYPE into the
      answer section.  If there was no delegation from
      authoritative data, look for the best one from the cache, and
      put it in the authority section.  Go to step 6.

     5. Using the local resolver or a copy of its algorithm (see
      resolver section of this memo) to answer the query.  Store
      the results, including any intermediate CNAMEs, in the answer
      section of the response.


	 */
	private Message step4And5(QueryData question, Message msg)
	{
		//  Only if we support recurtion
		Message ret = msg;


		if( recursionAvailable && question.getMessage().isRecursiveDesired() ) {
			//  The resolver has the cache.  So it takes care of 4 & 5
			question.getMessage().setAuthorityAnswerOff();
			if( question.getPort() == -1 ) {
				//  TCP: resolve in this (TCP processor) thread. TCP used to get an
				//  empty NOERROR answer, which since UDP truncation (rec #12) is
				//  what a client got after retrying a large recursive answer.
				ret = resolveNow(question);
			} else if( (ret = cachedAnswer(question)) != null ) {
				//  Answered from the cache in this thread
			} else if( us.bringardner.parley.dns.resolve.ResolverThread.addQuery(question) ) {
				//  A resolver thread will answer
				ret = null;
			} else {
				//  Backlog full: say so now instead of dropping the query
				logBacklogFull();
				ret = us.bringardner.parley.dns.resolve.ResolverThread.failure(question, DNS.SERVER_ERROR);
			}
		} else {
			//  Recursion available but not desired, and not our name:
			//  REFUSED (it used to be an empty NOERROR answer).
			ret.setResponseCodeRefused();
		}
		if( ret != null ) {
			ret.setID(msg.getID());
		}

		return ret;

	}

	/**
	 * A recursive answer from the cache (no network, already validated when
	 * validation is on), shaped for the client; null if a resolver thread is
	 * needed.
	 */
	private Message cachedAnswer(QueryData question) {
		us.bringardner.parley.dns.resolve.Resolver.Answer a;
		try {
			a = us.bringardner.parley.dns.resolve.ResolverThread.cachedFor(question, question.getQuestion());
		} catch(RuntimeException ex) {
			logError("Cache lookup failed for "+question.getQuestion(), ex);
			return null;
		}
		if( a == null || a.msg == null ) {
			return null;
		}
		us.bringardner.parley.dns.resolve.ResolverThread.finish(a.msg, question, a.result, false);
		return a.msg;
	}

	/** @return true if the name is in one of our zones */
	private boolean isLocalName(Section s) {
		return getZone(s) != null;
	}

	/**
	 * Our zone answered with a CNAME chain that ends outside our zones
	 * (req.getCnameTarget()).
	 * <ul>
	 * <li>No recursion (not available or not desired): the chain is the
	 *     authoritative answer, NOERROR; the client follows the rest.</li>
	 * <li>TCP: resolve the target now and answer chain + target.</li>
	 * <li>UDP: a resolver thread resolves the target and sends chain + target
	 *     (returns null: nothing to send now). If its backlog is full the
	 *     chain is sent as it is.</li>
	 * </ul>
	 */
	private Message completeOutOfZoneCname(QueryData req, Message partial) {
		if( !recursionAvailable || !req.getMessage().isRecursiveDesired() ) {
			req.setCnameTarget(null);
			return partial;
		}
		if( req.getPort() == -1 ) {
			us.bringardner.parley.dns.resolve.Resolver.Answer a = resolveOrNull(req, req.getCnameTarget());
			req.setCnameTarget(null);
			Message ret = us.bringardner.parley.dns.resolve.ResolverThread.completeCnameAnswer(partial, a == null ? null : a.msg);
			us.bringardner.parley.dns.resolve.ResolverThread.finish(ret, req, a == null ? null : a.result, true);
			return ret;
		}
		req.setPartialAnswer(partial);
		if( us.bringardner.parley.dns.resolve.ResolverThread.addQuery(req) ) {
			return null;
		}
		//  The chain alone is a valid answer: the client's resolver restarts
		//  the lookup at the target (RFC 1034 4.3.2 step 3a)
		logBacklogFull();
		req.setPartialAnswer(null);
		req.setCnameTarget(null);
		return partial;
	}

	private void logBacklogFull() {
		String msg = us.bringardner.parley.dns.resolve.ResolverThread.backlogFullWarning();
		if( msg != null ) {
			logError(msg);
		}
	}

	/** Resolve (and validate) in the calling thread; null if it fails. */
	private us.bringardner.parley.dns.resolve.Resolver.Answer resolveOrNull(QueryData req, Section s) {
		try {
			return us.bringardner.parley.dns.resolve.ResolverThread.resolveFor(req, s);
		} catch(RuntimeException | StackOverflowError ex) {
			logError("Resolver failed for "+s, ex);
			return null;
		}
	}

	/**
	 * Resolve a recursive query in the calling thread (used for TCP).
	 * @return the answer, or SERVFAIL if it could not be resolved
	 */
	private Message resolveNow(QueryData question) {
		Message ret = null;
		us.bringardner.parley.dns.resolve.Resolver.Answer a = resolveOrNull(question, question.getQuestion());
		if( a != null ) {
			ret = a.msg;
		}
		if( ret == null ) {
			ret = us.bringardner.parley.dns.resolve.ResolverThread.failure(question, DNS.SERVER_ERROR);
		}
		us.bringardner.parley.dns.resolve.ResolverThread.finish(ret, question, a == null ? null : a.result, false);
		return ret;
	}

	/*
  6. Using local data only, attempt to add other RRs which may be
      useful to the additional section of the query.  Exit.
	 */

	/**
	 * A zone transfer (AXFR, RFC 5936; IXFR is answered with the whole zone,
	 * as RFC 1995 4 allows). Only for clients in parley.dns.axfrAllow or requests
	 * signed with a TSIG key in parley.dns.axfrKeys, only over TCP,
	 * and only for the name of a zone we serve; otherwise REFUSED.
	 * <p>
	 * The answer is the SOA, every record of the zone, and the SOA again,
	 * split over as many messages as needed.
	 * An IXFR over UDP gets only the SOA, which tells the client to use TCP
	 * (or that it is up to date).
	 * 
	 * @param empty a NOERROR response with the question, used for the first message
	 */
	List<Message> zoneTransfer(QueryData req, Section question, Message empty) {
		List<Message> ret = new ArrayList<Message>();
		Zone zone = getZone(question.getName());
		boolean tcp = req.getPort() < 0;
		//  By address (parley.dns.axfrAllow) or by TSIG key (parley.dns.axfrKeys, from anywhere)
		String key = req.getTsigKey();
		boolean allowed = axfrAllow.matches(req.getClient()) || (key != null && axfrKeys.contains(key));
		//  (a secondary zone that is not served is not ours to transfer)
		boolean notServed = zone != null && secondaries != null && secondaries.isUnavailable(zone.getName());
		if( zone == null || notServed || !allowed || (!tcp && question.getType() == DNS.AXFR) ) {
			final String why = zone == null ? "not our zone" : notServed ? "a secondary zone that is not served now" : !allowed ? "client not in "+PROP_AXFR_ALLOW+" and not signed with a key in "+PROP_AXFR_KEYS : "AXFR over UDP";
			log(() -> "Zone transfer of "+question.getName()+" for "+req.getClient()+" refused: "+why);
			empty.setResponseCodeRefused();
			ret.add(empty);
			return ret;
		}
		empty.setAuthorityAnswerOn();
		Soa soa = zone.getSoa();
		if( !tcp ) {
			//  IXFR over UDP
			empty.addAnswer(soa.copy());
			ret.add(empty);
			return ret;
		}

		List<RR> records = new ArrayList<RR>();
		records.add(soa.copy());
		List<Name> names = zone.getNames();
		List<List<RR>> rrs = zone.getRrs();
		for(int i=0; i < names.size() && i < rrs.size(); i++ ) {
			for(RR rr : rrs.get(i)) {
				if( rr.getType() != DNS.SOA ) {
					records.add(rr);
				}
			}
		}
		SignedZone sz = zone.getSigned();
		if( sz != null ) {
			for(List<us.bringardner.parley.dns.Rrsig> sigs : sz.allSigs().values()) {
				records.addAll(sigs);
			}
			records.addAll(sz.allNsec3());
			//  In canonical name order, each name's records together (as other
			//  servers send a signed zone; some tools expect it)
			RR first = records.get(0);
			List<RR> rest = new ArrayList<RR>(records.subList(1, records.size()));
			Map<RR, String> keys = new java.util.IdentityHashMap<RR, String>();
			for(RR rr : rest) {
				keys.put(rr, Canonical.sortKey(rr.getName()));
			}
			rest.sort((x, y) -> keys.get(x).compareTo(keys.get(y)));
			records.clear();
			records.add(first);
			records.addAll(rest);
		}
		records.add(soa.copy());

		Message cur = empty;
		int size = Header.LEN + question.size();
		for(RR rr : records) {
			int rrSize = estimateSize(rr);
			if( size + rrSize > AXFR_MESSAGE_SIZE && cur.getAnswerCount() > 0 ) {
				ret.add(cur);
				cur = new Message();
				cur.setHeader(empty.getHeader().copy());
				cur.setMessageTypeResponse();
				cur.setAuthorityAnswerOn();
				cur.setResponseCodeNoError();
				size = Header.LEN;
			}
			cur.addAnswer(rr);
			size += rrSize;
		}
		ret.add(cur);
		final int n = records.size();
		final int m = ret.size();
		log(() -> "Zone transfer of "+zone.getName()+" (serial "+Integer.toUnsignedString(soa.getSerial())+") to "+req.getClient()+": "+n+" records in "+m+" messages");
		return ret;
	}

	/**
	 * A NOTIFY (RFC 1996) for a zone we are a secondary for: from the primary only (and signed with
	 * its key when one is set), answered NOERROR and the zone is checked at once, in the background.
	 * NOTAUTH for a zone we are not a secondary for, REFUSED from anyone else.
	 */
	Message notified(QueryData req, Header hdr, SecondaryZones sec) {
		Message ret = new Message();
		ret.setHeader(hdr);
		ret.setMessageTypeResponse();
		Section q = null;
		for(Section s : req.getMessage().getQuestion()) {
			ret.setQuestion(s);
			q = s;
		}
		SecondaryZones.Entry e = q != null && q.getType() == DNS.SOA ? sec.get(q.getName()) : null;
		if( e == null ) {
			final Section asked = q;
			log(() -> "NOTIFY"+(asked == null ? "" : " for "+asked.getName())+" from "+req.getClient()+" ignored: not a secondary zone of ours");
			ret.getHeader().setRCODE(ZoneUpdater.NOTAUTH);
			return ret;
		}
		String key = req.getTsigKey();
		boolean keyOk = sec.getKey() == null || (key != null && key.equalsIgnoreCase(sec.getKey().getName()));
		if( !sec.isPrimary(req.getClient()) || !keyOk ) {
			log(() -> "NOTIFY for "+e.getName()+" from "+req.getClient()+" refused: not from the primary "+sec.getPrimary()
					+(sec.getKey() == null ? "" : " signed with "+sec.getKey().getName()));
			ret.setResponseCodeRefused();
			return ret;
		}
		ret.setAuthorityAnswerOn();
		ret.setResponseCodeNoError();
		log(() -> "NOTIFY for "+e.getName()+" from "+req.getClient()+": checking the zone");
		sec.notified(e);
		return ret;
	}

	/** Upper bound of a record's size on the wire (without name compression). */
	private static int estimateSize(RR rr) {
		Message m = new Message();
		m.addAnswer(rr);
		return m.toByteArray().length - Header.LEN;
	}

	/**
	 * A dynamic update (RFC 2136). Allowed for requests signed with a key in
	 * parley.dns.updateKeys, or from an address in parley.dns.updateAllow; REFUSED
	 * otherwise. The changes are appended to the zone's journal (the zone
	 * file is never rewritten) before the new zone is published; the serial
	 * goes up and the secondaries get a NOTIFY.
	 */
	Message update(QueryData req, Header hdr) {
		Message reqMsg = req.getMessage();
		Message ret = new Message();
		ret.setHeader(hdr);
		ret.setMessageTypeResponse();
		Section zs = ZoneUpdater.zoneSection(reqMsg);
		for(Section s : reqMsg.getQuestion()) {
			ret.setQuestion(s);
		}
		if( zs == null ) {
			ret.setResponseCodeFormatError();
			return ret;
		}
		String key = req.getTsigKey();
		boolean signed = key != null && updateKeys.contains(key);
		if( !signed && req.isUdp() && !req.getClient().isLoopbackAddress() && updateAllow.matches(req.getClient()) ) {
			//  Round 5 #86: a UDP source address can be forged, so an address alone
			//  authorizes an UPDATE only over TCP (whose handshake proves it). A
			//  loopback address can't come from another host (the kernel drops such
			//  packets), so local tools such as nsupdate keep working over UDP
			log(() -> "UPDATE of "+zs.getName()+" from "+req.getClient()+" over UDP refused: "+PROP_UPDATE_ALLOW+" applies over TCP only; use TCP or a key in "+PROP_UPDATE_KEYS);
			ret.setResponseCodeRefused();
			return ret;
		}
		if( refusedZone(zs.getName(), String.valueOf(req.getClient())) != null ) {
			ret.setResponseCodeRefused();
			return ret;
		}
		boolean allowed = signed || updateAllow.matches(req.getClient());
		if( !allowed ) {
			log(() -> "UPDATE of "+zs.getName()+" from "+req.getClient()+" refused: not signed with a key in "+PROP_UPDATE_KEYS+" and not in "+PROP_UPDATE_ALLOW);
			ret.setResponseCodeRefused();
			return ret;
		}
		applyUpdate(reqMsg, zs, ret, req.getClient()+(key == null ? "" : " key "+key));
		return ret;
	}

	/**
	 * Why this zone's records can't be changed here, or null: a secondary zone is changed at its primary, and the
	 * catalog zone is made by the server.
	 */
	String refusedZone(String zone, String from) {
		SecondaryZones sec = secondaries;
		if( sec != null && sec.find(zone) != null ) {
			//  A secondary zone is changed at its primary (and comes here with the next transfer)
			String why = sec.find(zone).getName()+" is a secondary zone; send the update to its primary, "+sec.getPrimary();
			if( from != null ) {
				log(() -> "UPDATE of "+zone+" from "+from+" refused: "+why);
			}
			return why;
		}
		String catalog = catalogZoneName;
		if( catalog != null && catalog.equalsIgnoreCase(stripDot(zone)) ) {
			//  made by the server from the zones it serves
			String why = "it is the catalog zone, which the server makes from the zones it serves";
			if( from != null ) {
				log(() -> "UPDATE of "+zone+" from "+from+" refused: "+why);
			}
			return why;
		}
		return null;
	}

	/**
	 * A change made in this process by someone already allowed to make it (the server's own web page), applied
	 * as a dynamic update is: journaled, the serial raised, the secondaries told.
	 *
	 * @param reqMsg an UPDATE message, as read from its bytes
	 * @param from   who makes it, for the journal and the log
	 * @return the response code
	 */
	int applyLocalUpdate(Message reqMsg, String from) {
		Section zs = ZoneUpdater.zoneSection(reqMsg);
		if( zs == null ) {
			return DNS.FORMAT_ERROR;
		}
		if( refusedZone(zs.getName(), from) != null ) {
			return DNS.REFUSED;
		}
		Message ret = new Message();
		ret.setHeader(reqMsg.getHeader());
		ret.setMessageTypeResponse();
		applyUpdate(reqMsg, zs, ret, from);
		return ret.getResponseCode();
	}

	/** Change the zone of an UPDATE that is allowed; the response code of ret says what came of it */
	private void applyUpdate(Message reqMsg, Section zs, Message ret, String from) {
		synchronized(this) {
			String zn = zs.getName();
			Zone zone = getZone(zn.endsWith(".") ? zn.substring(0, zn.length()-1) : zn);
			if( zone == null || zs.getDnsClass() != zone.getSoa().getDnsClass() ) {
				ret.getHeader().setRCODE(ZoneUpdater.NOTAUTH);
				return;
			}
			if( zone.getSigned() != null && zone.getSigned().isPresigned() ) {
				//  We have no keys to sign the change with
				log(() -> "UPDATE of "+zs.getName()+" refused: the zone is signed elsewhere");
				ret.setResponseCodeRefused();
				return;
			}
			ZoneUpdater.Result r;
			//  An UPDATE changes the zone's own records: a zone with $INHERIT is built from them and its
			//  the shared zone's again (a signed zone is updated without its DNSSEC records, then signed again)
			Zone own = zone.getOwn();
			if( own.isVirtual() ) {
				//  A mail domain's zone has no file until its records change: write it now, for the journal
				try {
					writeZoneFile(own);
				} catch(IOException ex) {
					logError("UPDATE of "+zone.getName()+" not made: can't write its zone file", ex);
					ret.setResponseCodeServerFailure();
					return;
				}
			}
			try {
				r = ZoneUpdater.apply(own, reqMsg);
			} catch(RuntimeException ex) {
				//  e.g. a record the zone file reader can't take: nothing was changed
				logError("UPDATE of "+zone.getName()+" failed", ex);
				ret.setResponseCodeServerFailure();
				return;
			}
			if( r.changed() ) {
				if( staleSigned.contains(Canonical.key(zone.getName())) ) {
				log(() -> "UPDATE of "+zs.getName()+" refused: the zone file changed but can't be signed, an older version is served");
				ret.setResponseCodeServerFailure();
				return;
			}
			//  Signed first: a change that can't be signed is not made (round 5 #88)
				Zone served = own.getInheritFrom() != null ? withInherited(r.zone, zoneSet.zones)
						: prepareZone(r.zone, zone, true, zoneSet.zones, true);
				if( served == null ) {
					logError("UPDATE of "+zone.getName()+" not made: the zone can't be signed");
					ret.setResponseCodeServerFailure();
					return;
				}
				try {
					writeJournal(own, r.journal, "from "+from);
				} catch(IOException ex) {
					logError("Can't write the journal of "+zone.getName()+"; the update was not made", ex);
					ret.setResponseCodeServerFailure();
					return;
				}
				publishUpdatedZone(zone, served);
				final int n = r.journal.size();
				log(() -> "UPDATE of "+zone.getName()+" from "+from
						+": "+n+" journal entries, serial "+Integer.toUnsignedString(r.zone.getSoa().getSerial()));
				ZoneNotifier nf = notifier;
				if( nf != null ) {
					nf.notifyZone(served);
				}
				republishHeirs(served);
			}
			ret.getHeader().setRCODE(r.rcode);
		}
	}

	/**
	 * Append the changes to the zone's journal (created with the zone file's serial as its base); why is written as a
	 * comment.
	 * <p>
	 * Round 5 #84: crash safe. The header goes into an empty file too (a failed first
	 * write used to leave one, and later entries then lacked the 'base' line); each
	 * update is framed by 'begin' and 'end' lines, so a torn last update is ignored on
	 * replay; a failed write is cut off again.
	 */
	private void writeJournal(Zone zone, List<String> lines, String why) throws IOException {
		FileSource jnl = zone.getJournalFile();
		if( jnl == null ) {
			//  A zone that was not loaded from a file (only kept in memory)
			return;
		}
		//  ("rw" makes the file if it isn't there)
		try(IRandomAccessStream ch = jnl.getRandomAccessStream("rw")) {
			long start = ch.length();
			StringBuilder b = new StringBuilder();
			if( start == 0 ) {
				b.append("; Dynamic updates of ").append(zone.getName()).append(" (RFC 2136), applied on top of ")
					.append(zone.getMasterFile().getName()).append(".\n; Edit the zone file and raise its serial to start over.\n");
				b.append("base ").append(Integer.toUnsignedString(zone.getSoa().getSerial())).append('\n');
			}
			b.append("; ").append(new Date()).append(' ').append(why.replace('\n', ' ').replace('\r', ' ')).append('\n');
			b.append("begin\n");
			for(String l : lines) {
				b.append(l).append('\n');
			}
			b.append("end\n");
			byte [] data = b.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
			try {
				ch.seek(start);
				ch.write(data);
				ch.sync();
			} catch(IOException | RuntimeException ex) {
				//  no half update left at the end of the journal
				try {
					ch.setLength(start);
					ch.sync();
				} catch(IOException ignore) {
				}
				throw ex;
			}
		}
	}

	/** Replace a zone with its updated version, in one step. */
	private void publishUpdatedZone(Zone old, Zone updated) {
		ZoneSet cur = zoneSet;
		Map<String, Zone> zones = new HashMap<String, Zone>(cur.zones);
		zones.put(updated.getName().toLowerCase(), updated);
		Map<String, Zone> byFile = new HashMap<String, Zone>(cur.byFile);
		for(Map.Entry<String, Zone> e : cur.byFile.entrySet()) {
			if( e.getValue() == old ) {
				byFile.put(e.getKey(), updated);
			}
		}
		zoneSet = new ZoneSet(Collections.unmodifiableMap(zones), Collections.unmodifiableMap(byFile));
	}

	/** RFC 1982 serial arithmetic: is a before b? */
	static boolean serialBefore(int a, int b) {
		return a != b && (b - a) > 0;
	}

	/** When it started serving (ms since the epoch), or 0 */
	public long getStartedAt() {
		return running ? startedAt : 0;
	}

	/** The TCP port it serves, once started */
	public int getTcpPort() {
		int ret = getLocalPort();
		return ret > 0 ? ret : servingTcpPort;
	}

	/** The names of the TSIG keys that may send dynamic updates */
	public java.util.Set<String> getUpdateKeyNames() {
		return updateKeys;
	}

	/** The folder of the zone files, once they are loaded */
	public FileSource getZoneDirectory() {
		return zoneDir;
	}

	/** Zone files that failed to load and zones that can't inherit, as "file or zone: why", sorted */
	public List<String> getZoneErrors() {
		List<String> ret = new ArrayList<String>();
		for(Map.Entry<String, String> e : new java.util.TreeMap<String, String>(zoneErrors).entrySet()) {
			ret.add(e.getKey()+": "+e.getValue());
		}
		return ret;
	}

	/**
	 * Register the management bean ({@link DnsServerMXBean}) as
	 * {@code us.bringardner.parley:type=Dns,name=NAME} (with {@code ,instance=N} when the name is taken);
	 * it is unregistered when the server stops. main() does this on the platform MBean server, where
	 * the JVM's own settings (com.sun.management.jmxremote.*) make it reachable remotely.
	 * @return its name
	 */
	public javax.management.ObjectName registerManagement(javax.management.MBeanServer mbeans, String name)
			throws javax.management.JMException {
		String base = "us.bringardner.parley:type=Dns,name="+javax.management.ObjectName.quote(name);
		if( name.matches("[A-Za-z0-9_.\\-]+") ) {
			base = "us.bringardner.parley:type=Dns,name="+name;
		}
		for(int i = 1;; i++) {
			javax.management.ObjectName n = new javax.management.ObjectName(i == 1 ? base : base+",instance="+i);
			try {
				mbeans.registerMBean(new javax.management.StandardMBean(new DnsServerManagement(this), DnsServerMXBean.class, true), n);
				managementServer = mbeans;
				managementName = n;
				return n;
			} catch(javax.management.InstanceAlreadyExistsException e) {
				if( i > 100 ) {
					throw e;
				}
			}
		}
	}

	void unregisterManagement() {
		javax.management.ObjectName n = managementName;
		javax.management.MBeanServer m = managementServer;
		managementName = null;
		if( n != null && m != null ) {
			try {
				m.unregisterMBean(n);
			} catch(javax.management.JMException ignore) {
				//  gone already
			}
		}
	}

	/**
	 * The zone to serve for a zone with an $INHERIT line (a listed domain's too): its own records
	 * plus the shared zone's, read under its name (see {@link Zone#inherit(Zone, Zone)}). When the
	 * shared zone isn't set or can't be read, only the zone's own records are served (logged), or
	 * the version last built with it. Such a zone is not signed: DNSSEC keys for it are not used
	 * (logged).
	 * @param own the zone as loaded (and updated)
	 * @param zones the zones served (or about to be), by lower case name
	 */
	private Zone withInherited(Zone own, Map<String, Zone> zones) {
		String key = "zone "+own.getName().toLowerCase();
		SharedZone sz = sharedZone;
		Zone parent = null;
		String problem;
		if( sz == null ) {
			problem = PROP_SHARED_ZONE+" is not set";
		} else if( !sz.isReady() ) {
			problem = "the shared zone "+sz.getFile()+" can't be read";
		} else {
			problem = null;
			try {
				parent = sz.under(own.getName(), zoneDir);
			} catch(IOException e) {
				problem = String.valueOf(e.getMessage());
			}
		}
		if( parent == null ) {
			//  The last version built with the shared zone is served while it's gone (its own records
			//  alone would have a lower serial, which secondaries take for an older zone)
			Zone last = zoneSet.zones.get(own.getName().toLowerCase());
			if( last != null && last.isInherited() && last.getOwn() == own ) {
				String why = "inherits the shared zone, but "+problem+": still serving the version built with it";
				logError("Zone "+own.getName()+" "+why);
				zoneErrors.put(key, why);
				return last;
			}
			String why = "inherits the shared zone, but "+problem+": serving only its own records";
			logError("Zone "+own.getName()+" "+why);
			zoneErrors.put(key, why);
			return own;
		}
		zoneErrors.remove(key);
		List<DnssecKey> keys = dnssecKeys.get(Canonical.key(own.getName()));
		if( keys != null && !keys.isEmpty() ) {
			logError("DNSSEC: "+own.getName()+" inherits the shared zone, and such zones are not signed: its keys in "
					+getDnssecKeyDir()+" are not used");
		}
		return Zone.inherit(own, parent);
	}

	/**
	 * After a zone changed (an UPDATE, signed again with a new serial): the zones that inherit
	 * from it are built again and published, and their secondaries get a NOTIFY.
	 */
	private void republishHeirs(Zone parent) {
		String key = parent.getName().toLowerCase();
		ZoneSet cur = zoneSet;
		for(Zone z : new ArrayList<Zone>(cur.zones.values())) {
			Zone own = z.getOwn();
			if( key.equals(own.getInheritFrom()) ) {
				Zone served = withInherited(own, zoneSet.zones);
				publishUpdatedZone(z, served);
				ZoneNotifier nf = notifier;
				if( nf != null ) {
					nf.notifyZone(served);
				}
			}
		}
	}

	/** Most SVCB/HTTPS AliasMode records followed for the additional section. */
	static final int MAX_SVCB_ALIAS_CHAIN = 8;

	/**
	 * Additional section processing for SVCB and HTTPS answers (RFC 9460 4.2):
	 * for each one in the answer, add the addresses (A and AAAA) of its
	 * target, when we are authoritative for the target, so the client does
	 * not need another query. For AliasMode records the target's own SVCB /
	 * HTTPS records are added too, and their targets' addresses, following at
	 * most MAX_SVCB_ALIAS_CHAIN aliases. Nothing is added twice, and nothing
	 * that is already in the answer.
	 */
	private Message step6(QueryData question, Message ret) {
		if( ret == null || !ret.isAuthority() || ret.getAnswerCount() == 0 ) {
			return ret;
		}
		java.util.Set<String> have = new java.util.HashSet<String>();
		for(RR rr : ret.getAnswer()) {
			have.add(rrKey(rr));
		}
		for(RR rr : ret.getAdditional()) {
			have.add(rrKey(rr));
		}
		java.util.Set<String> visited = new java.util.HashSet<String>();
		List<RR> answers = new ArrayList<RR>(ret.getAnswer());
		for(RR rr : answers) {
			if( rr instanceof Svcb ) {
				addSvcbAdditional(ret, (Svcb)rr, have, visited, 0);
			}
		}
		return ret;
	}

	private void addSvcbAdditional(Message ret, Svcb svcb, java.util.Set<String> have, java.util.Set<String> visited, int depth) {
		String target = svcb.getTarget();
		if( target.isEmpty() ) {
			if( svcb.isAliasMode() ) {
				//  AliasMode with "." : the service is not available (RFC 9460 2.5.1)
				return;
			}
			//  ServiceMode with "." : the owner name
			target = svcb.getName();
		}
		String key = target.toLowerCase()+"/"+svcb.getType();
		if( !visited.add(key) ) {
			return;
		}
		Name targetName = new Name(target);
		Zone zone = getZoneFor(targetName);
		if( zone == null ) {
			return;
		}
		if( svcb.isAliasMode() && depth < MAX_SVCB_ALIAS_CHAIN ) {
			for(RR rr : localRRs(zone, targetName, svcb.getType())) {
				if( addOnce(ret, rr, have) ) {
					addSvcbAdditional(ret, (Svcb)rr, have, visited, depth+1);
				}
			}
		}
		List<RR> addresses = new ArrayList<RR>();
		addresses.addAll(localRRs(zone, targetName, DNS.A));
		addresses.addAll(localRRs(zone, targetName, DNS.AAAA));
		for(RR rr : addresses) {
			addOnce(ret, rr, have);
		}
	}

	/** Copies of the records of a type at a name in a zone (from a wildcard: named after the name, RFC 4592). */
	private static List<RR> localRRs(Zone zone, Name name, int type) {
		List<RR> ret = new ArrayList<RR>();
		List<RR> list = zone.getMatchingRRs(name);
		if( list != null ) {
			for(RR rr : list) {
				if( rr.getType() == type ) {
					RR copy = rr.copy();
					if( Zone.isFromWildcard(rr, name.toString()) ) {
						copy.setName(name.toString());
					}
					ret.add(copy);
				}
			}
		}
		return ret;
	}

	private static boolean addOnce(Message ret, RR rr, java.util.Set<String> have) {
		if( have.add(rrKey(rr)) ) {
			ret.addAdditional(rr);
			return true;
		}
		return false;
	}

	/** Name, type and rdata of a record, to recognise one that is already in the message. */
	private static String rrKey(RR rr) {
		String data;
		try {
			data = rr.getRdataAsString();
		} catch(RuntimeException ex) {
			byte [] r = rr.getRdata();
			data = r == null ? "" : java.util.Arrays.toString(r);
		}
		return new Name(rr.getName()).toString().toLowerCase()+"/"+rr.getType()+"/"+data;
	}

	/**
	 * Get the zone for the fully qualified dns name by traversing
	 * the name dot by dot to find the domain.
	 * 
	 * @param nn, The fqdns name
	 * @return the correct zone or null if the name is not in a valid domain.
	 */
	// ------------------------------------------------------------ DNSSEC

	private volatile FileSource dnssecKeyDir;
	private volatile int dnssecValidity = ZoneSigner.DEFAULT_VALIDITY;
	private volatile Map<String, List<DnssecKey>> dnssecKeys = Collections.emptyMap();
	private volatile long dnssecKeyStamp = Long.MIN_VALUE;

	/** The directory of the DNSSEC keys; null for the default (the zone directory). */
	public void setDnssecKeyDir(FileSource dir) {
		dnssecKeyDir = dir;
		dnssecKeyStamp = Long.MIN_VALUE;
	}

	/** The directory the DNSSEC keys are read from (null if there is none yet). */
	public FileSource getDnssecKeyDir() {
		FileSource d = dnssecKeyDir;
		return d != null ? d : zoneDir;

	}

	/** How long signatures are valid, in seconds (at least an hour). */
	public void setDnssecValidity(int seconds) {
		if( seconds < 3600 ) {
			throw new IllegalArgumentException(PROP_DNSSEC_VALIDITY+" must be at least an hour: "+seconds);
		}
		dnssecValidity = seconds;
	}

	public int getDnssecValidity() {
		return dnssecValidity;
	}

	//  NSEC3: the zones (lower case) or "*", and the parameters
	private volatile java.util.Set<String> nsec3Zones = Collections.emptySet();
	private volatile us.bringardner.parley.dns.dnssec.Nsec3Params nsec3Params = us.bringardner.parley.dns.dnssec.Nsec3Params.DEFAULT;

	/**
	 * Sign these zones with NSEC3 (RFC 5155) instead of NSEC.
	 * 
	 * @param zones zone names separated by commas or spaces, "*" for every
	 *        zone, null or empty for none
	 */
	public void setDnssecNsec3(String zones, us.bringardner.parley.dns.dnssec.Nsec3Params params) {
		java.util.Set<String> set = new java.util.HashSet<String>();
		if( zones != null ) {
			for(String z : zones.split("[,\\s]+")) {
				if( !z.trim().isEmpty() ) {
					set.add(z.trim().equals("*") ? "*" : Canonical.key(z.trim()));
				}
			}
		}
		if( params.getIterations() > 0 || params.getSalt().length > 0 ) {
			log("NSEC3 with "+params.getIterations()+" iterations and a salt: RFC 9276 recommends 0 iterations and no salt");
		}
		nsec3Params = params;
		nsec3Zones = Collections.unmodifiableSet(set);
	}

	/** The NSEC3 parameters for a zone, or null to use NSEC. */
	us.bringardner.parley.dns.dnssec.Nsec3Params nsec3For(String zone) {
		java.util.Set<String> z = nsec3Zones;
		return z.contains("*") || z.contains(Canonical.key(zone)) ? nsec3Params : null;
	}

	/** The keys found for each zone (lower case name, no trailing dot). */
	public Map<String, List<DnssecKey>> getDnssecKeys() {
		return dnssecKeys;
	}

	private boolean dnssecKeysChanged() {
		return DnssecKey.dirStamp(getDnssecKeyDir()) != dnssecKeyStamp;
	}

	/** Read the key directory again if a key file was added, removed or changed. */
	synchronized void reloadDnssecKeys() {
		FileSource dir = getDnssecKeyDir();
		long stamp = DnssecKey.dirStamp(dir);

		if( stamp == dnssecKeyStamp ) {
			return;
		}
		List<String> errors = new ArrayList<String>();
		Map<String, List<DnssecKey>> keys = DnssecKey.loadDir(dir, errors);
		for(String e : errors) {
			logError("DNSSEC key "+e);
		}
		for(Map.Entry<String, List<DnssecKey>> e : keys.entrySet()) {
			final String z = e.getKey();
			final String list = e.getValue().toString();
			log(() -> "DNSSEC keys for "+z+": "+list);
		}
		dnssecKeys = keys;
		dnssecKeyStamp = stamp;
	}

	/**
	 * The zone to serve for a loaded (or updated) zone: signed if the key
	 * directory has keys for it, as it is otherwise.
	 * 
	 * @param current the zone served now under that name, or null. It is
	 *        kept if its data and keys are unchanged (unless
	 *        force), and if signing fails while its signatures are still valid.
	 * @param zones the zones (by lower case name) that will be served
	 */
	Zone prepareZone(Zone loaded, Zone current, boolean force, Map<String, Zone> zones) {
		return prepareZone(loaded, current, force, zones, false);
	}

	//  Signed zones served in an older version than their zone file, because the new one
	//  couldn't be signed (round 5 #88): no UPDATEs until it is
	private final java.util.Set<String> staleSigned = ConcurrentHashMap.newKeySet();
	//  When re-signing a zone last failed (s): it is tried again after RESIGN_RETRY
	private final Map<String, Long> signFailedAt = new ConcurrentHashMap<String, Long>();
	/** A zone that couldn't be signed again is tried again after this long (s). */
	static final long RESIGN_RETRY = 10*60;

	/**
	 * @param orNull return null if the zone has keys but can't be signed, instead of
	 *  falling back (an UPDATE or a re-sign is then not made at all)
	 */
	private Zone prepareZone(Zone loaded, Zone current, boolean force, Map<String, Zone> zones, boolean orNull) {
		Zone unsigned = loaded.getUnsigned();
		String name = Canonical.key(unsigned.getName());
		List<DnssecKey> keys = dnssecKeys.get(name);
		SignedZone cs = current == null ? null : current.getSigned();
		if( unsigned.isPresigned() ) {
			//  Signed elsewhere: served as it is
			if( cs != null && cs.unsigned == unsigned ) {
				return current;
			}
			if( keys != null && !keys.isEmpty() ) {
				logError("DNSSEC: "+name+" is signed in its zone file; the keys in "+getDnssecKeyDir()+" are not used for it");
			}
			ZoneSigner.Result r = ZoneSigner.presigned(unsigned, System.currentTimeMillis()/1000);
			for(String w : r.warnings) {
				logError("DNSSEC: "+w);
			}
			SignedZone sz = r.zone.getSigned();
			log(() -> "DNSSEC: "+name+" was signed elsewhere ("+sz.mode+", "+sz.rrsigCount+" signatures), valid until "
					+new Date(sz.expires*1000));
			return r.zone;
		}
		if( keys == null || keys.isEmpty() ) {
			if( cs != null ) {
				logError("DNSSEC: no keys for "+name+" any more, serving it unsigned");
			}
			return unsigned;
		}
		long now = System.currentTimeMillis()/1000;
		us.bringardner.parley.dns.dnssec.Nsec3Params nsec3 = nsec3For(name);
		String mode = nsec3 == null ? "NSEC" : "NSEC3 "+nsec3;
		if( !force && cs != null && cs.unsigned == unsigned && cs.keyId.equals(ZoneSigner.keyId(keys, now))
				&& cs.mode.equals(mode) ) {
			return current;
		}
		try {
			long start = System.currentTimeMillis();
			ZoneSigner.Result r = ZoneSigner.sign(unsigned, keys, now, dnssecValidity, nsec3);
			staleSigned.remove(name);
			signFailedAt.remove(name);
			for(String w : r.warnings) {
				logError("DNSSEC: "+w);
			}
			SignedZone sz = r.zone.getSigned();
			final long ms = System.currentTimeMillis()-start;
			log(() -> "DNSSEC: signed "+name+" with "+sz.mode+" (serial "+Integer.toUnsignedString(unsigned.getSoa().getSerial())+", "
					+sz.size()+" names, "+sz.rrsigCount+" signatures, "+ms+" ms), valid until "
					+new Date(sz.expires*1000));
			return r.zone;
		} catch(RuntimeException ex) {
			if( orNull ) {
				logError("DNSSEC: can't sign "+name+" ("+ex.getMessage()+")", ex);
				return null;
			}
			if( cs != null && cs.expires > now ) {
				//  Round 5 #88: unsigned, it would be BOGUS to every validator while the
				//  parent has a DS. The last signed version is served until it expires,
				//  even if it is older than the zone file.
				logError("DNSSEC: can't sign "+name+" ("+ex.getMessage()+"): still serving the previous signed version"
						+(cs.unsigned == unsigned ? "" : ", WITHOUT the latest changes to the zone file (UPDATEs are refused until it is signed)")
						+", valid until "+new Date(cs.expires*1000)+". Fix the keys or the zone.", ex);
				if( cs.unsigned != unsigned ) {
					//  An UPDATE to the old version would be journaled against the old serial,
					//  and set aside (lost) at the next start
					staleSigned.add(name);
				}
				return current;
			}
			logError("DNSSEC: can't sign "+name+" ("+ex.getMessage()+"), serving it UNSIGNED: validators reject it while the parent has a DS", ex);
			return unsigned;
		}
	}

	/**
	 * Sign again, with the next serial, the zones whose signatures are due to
	 * be renewed (a quarter of their validity left) or whose keys reached a
	 * timing event (Publish, Activate, Inactive, Delete). The new serial is
	 * written to the zone's journal so it survives a restart, and the
	 * secondaries get a NOTIFY.
	 * 
	 * @param now seconds since 1970
	 * @return the number of zones signed
	 */
	synchronized int resignDue(long now) {
		int ret = 0;
		ZoneSet cur = zoneSet;
		for(Zone z : new ArrayList<Zone>(cur.zones.values())) {
			SignedZone sz = z.getSigned();
			if( sz != null && sz.isPresigned() ) {
				warnIfExpiring(sz, now);
				continue;
			}
			if( sz == null || now < sz.refreshAt ) {
				continue;
			}
			Zone base = sz.unsigned;
			Zone next = base.copyForUpdate();
			Soa soa = (Soa)base.getSoa().copy();
			soa.setSerial(soa.getSerial()+1);
			next.replaceSoa(soa);
			String key = Canonical.key(base.getName());
			Long failed = signFailedAt.get(key);
			if( failed != null && now-failed < RESIGN_RETRY ) {
				continue;
			}
			Zone served = prepareZone(next, z, true, zoneSet.zones, true);
			if( served == null ) {
				//  Round 5 #88: the current signatures are served while they are valid;
				//  tried again (and logged) every RESIGN_RETRY, not every minute
				signFailedAt.put(key, now);
				logError("DNSSEC: "+base.getName()+" not signed again; its signatures expire "+new Date(sz.expires*1000)
						+", trying again in "+RESIGN_RETRY/60+" minutes");
				continue;
			}
			try {
				writeJournal(base, Collections.singletonList("serial "+Integer.toUnsignedString(soa.getSerial())),
						"signed again (DNSSEC signatures renewed)");
			} catch(IOException ex) {
				logError("DNSSEC: can't write the journal of "+base.getName()+"; not signed again", ex);
				continue;
			}
			publishUpdatedZone(z, served);
			ZoneNotifier nf = notifier;
			if( nf != null ) {
				nf.notifyZone(served);
			}
			republishHeirs(served);
			ret++;
		}
		return ret;
	}

	//  zone -> when we last warned that its (presigned) signatures expire soon
	private final Map<String, Long> expiryWarned = new ConcurrentHashMap<String, Long>();
	/** Warn this long before the signatures of a zone signed elsewhere expire. */
	static final long PRESIGNED_WARNING = 3*24*3600;

	/**
	 * A zone signed elsewhere is never signed here: log (every 6 hours) when
	 * its signatures expire within 3 days, or have expired.
	 * @return true if a warning was logged
	 */
	boolean warnIfExpiring(SignedZone sz, long now) {
		if( sz.expires - now > PRESIGNED_WARNING ) {
			return false;
		}
		Long last = expiryWarned.get(sz.apex);
		if( last != null && now - last < 6*3600 ) {
			return false;
		}
		expiryWarned.put(sz.apex, now);
		if( sz.expires <= now ) {
			logError("DNSSEC: signatures of "+sz.apex+" (signed elsewhere) expired "+new Date(sz.expires*1000)
					+"; validators reject its answers until it is signed again and reloaded");
		} else {
			logError("DNSSEC: signatures of "+sz.apex+" (signed elsewhere) expire "+new Date(sz.expires*1000)
					+"; sign it again and replace the zone file");
		}
		return true;
	}

	private static String stripDot(String n) {
		return n.endsWith(".") ? n.substring(0, n.length()-1) : n;
	}

	private Zone getZoneFor(Name nn) {
		Zone ret = null;

		while(ret==null && nn != null ) {
			if( (ret = getZone(nn.toString())) == null ) {
				nn = nn.getParentName();
			}
		}
		return ret;
	}


	@Override
	public void stop() 	{
		unregisterManagement();
		shutdown = true;
		super.stop();
	}

	/** The same as {@link #stop(long)}. */
	public boolean stopAndWait(long timeoutMs) throws InterruptedException {
		return stop(timeoutMs, false);
	}

	/**
	 * Stop the server and wait (up to timeoutMs in total) for the threads it
	 * started to finish.
	 *
	 * @param timeoutMs 0 for as long as it takes
	 * @param interrupt true to interrupt the server's thread as well
	 * @return true if every thread finished in time
	 */
	@Override
	public boolean stop(long timeoutMs, boolean interrupt) throws InterruptedException {
		long deadline = System.currentTimeMillis()+(timeoutMs > 0 ? timeoutMs : TimeUnit.DAYS.toMillis(1));
		stop();
		Thread t = thread;
		boolean ret = true;
		if( t != null && t.isAlive() ) {
			//  its run() stops everything
			if( interrupt ) {
				t.interrupt();
			}
			if( t != Thread.currentThread() ) {
				t.join(Math.max(1, deadline-System.currentTimeMillis()));
				ret = !t.isAlive();
			}
		} else if( servicesUp ) {
			//  initServer() was called without starting the server
			stopServices();
		}
		for(Thread w : workers) {
			long left = deadline - System.currentTimeMillis();
			if( left > 0 ) {
				w.join(left);
			}
			ret &= !w.isAlive();
		}
		ret &= Resolver.awaitShutdown(Math.max(1, deadline - System.currentTimeMillis()));
		ret &= maintenance == null;
		return ret;
	}

	// ------------------------------------------------------------------ what an administration tool sees

	@Override
	public String getShortName() {
		return "dns";
	}

	/** The TCP ports, and the UDP one. */
	@Override
	public List<ListenerInfo> getListenerInfo() {
		List<ListenerInfo> ret = new ArrayList<ListenerInfo>();
		if( isRunning() ) {
			java.net.DatagramSocket udp = UDPProsessor.getSock();
			if( udp != null && !udp.isClosed() ) {
				InetAddress a = udp.getLocalAddress();
				ret.add(new ListenerInfo("udp", a.isAnyLocalAddress() ? "*" : a.getHostAddress(), udp.getLocalPort(), false, true, 0, 0));
			}
			ret.addAll(super.getListenerInfo());
		}
		return ret;
	}

	// ------------------------------------------------------------------ settings

	/**
	 * The DNS settings. Of the ones every framework server has, only the port, the bind address and the data
	 * store are here: DNS reads none of the others.
	 */
	@Override
	public List<SettingDescriptor> getSettingDescriptors() {
		List<SettingDescriptor> ret = new ArrayList<SettingDescriptor>();
		for(SettingDescriptor d : super.getSettingDescriptors()) {
			if( d.getKey().equals(PROPERTY_PORT) || d.getKey().equals(PROPERTY_DATA_STORE) ) {
				ret.add(d);
			}
		}
		ret.add(setting(PROP_BIND_ADDRESS, SettingType.TEXT, SettingSections.PORTS, "Bind address",
				"The local address the server listens on. Empty means only this machine (the loopback address); 0.0.0.0 means all of its addresses.").build());

		String s = SettingSections.PORTS;
		ret.add(number(PROP_UDP_PORT, s, "UDP port", "Empty: the port above.", null).min(0).max(65535).advanced(true).build());
		ret.add(text(PROP_UDP_BIND_ADDRESS, s, "UDP bind address", "Empty: the bind address above.").advanced(true).build());
		ret.add(number(PROP_TCP_PORT, s, "TCP port", "Empty: the port above.", null).min(0).max(65535).advanced(true).build());
		ret.add(text(PROP_TCP_BIND_ADDRESS, s, "TCP bind address", "Empty: the bind address above.").advanced(true).build());
		ret.add(number(PROP_TCP_BACKLOG, s, "TCP listen backlog", "How many connections may wait to be accepted.", "10").min(0).advanced(true).build());
		ret.add(number(PROP_TCP_PROC_COUNT, s, "TCP threads", "Threads that watch the TCP connections.", "1").min(1).advanced(true).build());

		s = SettingSections.STORAGE;
		ret.add(text(PROP_DNS_DIR, s, "DNS folder", "Holds the root hints and key files. Empty: the data store. A relative path is in the data store.").build());
		ret.add(text(PROP_ZONE_DIR, s, "Zone folder", "The folder of the zone files, <domain>.txt. A relative path is in the data store.").defaultValue("zones").build());
		ret.add(text(PROP_SHARED_ZONE, s, "Default records file", "Records every domain has unless switched off. Made if missing; empty: shared.zone.").build());
		ret.add(text(PROP_DOMAIN_LIST, s, "Domain list class", "Only to replace the user registry's domains: a class that lists the domains to serve.").advanced(true).build());
		ret.add(path(PROP_DOMAIN_LIST+"."+PropertiesDomainList.FILE, s, "Domain list file", "A properties file that lists the domains, where there is no user registry.").advanced(true).build());
		ret.add(text(PROP_DOMAIN_LIST+"."+PropertiesDomainList.KEY, s, "Domain list key", "The name in that file whose value lists the domains.").advanced(true).build());
		ret.add(text(PROP_CATALOG_ZONE, s, "Catalog zone", "A zone listing a primary's zones (RFC 9432).").advanced(true).build());
		ret.add(text(PROP_FILE_SOURCE, s, "File system", "The type of file system the server's files are on. Empty: the local disk.").advanced(true).build());

		s = SettingSections.CONNECTIONS;
		ret.add(number(PROP_TCP_MAX_CONNECTIONS, s, "Most TCP connections", "The most TCP connections served at once.",
				String.valueOf(TCPProsessor.DEFAULT_MAX_CONNECTIONS)).min(1).build());
		ret.add(number(PROP_TCP_MAX_CONNECTIONS_PER_CLIENT, s, "Most TCP connections per client", "0 means no limit.",
				String.valueOf(TCPProsessor.DEFAULT_MAX_CONNECTIONS_PER_CLIENT)).min(0).build());

		s = SettingSections.TIMEOUTS;
		ret.add(span(PROP_TCP_IDLE_TIMEOUT, s, "TCP idle time", "An idle TCP connection is closed after this long.", "10s").build());
		ret.add(span(PROP_UDP_TIMEOUT, s, "UDP read timeout", "Empty: the read timeout.", null).advanced(true).build());
		ret.add(span(PROP_TIMEOUT, s, "Read timeout", "For UDP, unless it has its own.", "5s").advanced(true).build());

		s = "Zone transfers and updates";
		ret.add(list(PROP_AXFR_ALLOW, s, "May transfer zones", "Addresses and networks allowed to transfer zones.").build());
		ret.add(list(PROP_AXFR_KEYS, s, "Transfer keys", "TSIG key names whose signed requests may transfer zones.").build());
		ret.add(list(PROP_NOTIFY, s, "Notify", "Secondaries to tell when a zone changes.").build());
		ret.add(text(PROP_NOTIFY_KEY, s, "Notify key", "TSIG key name that signs NOTIFY.").advanced(true).build());
		ret.add(number(PROP_NOTIFY_RETRIES, s, "Notify attempts", "Attempts per NOTIFY.", "5").min(0).advanced(true).build());
		ret.add(span(PROP_NOTIFY_TIMEOUT, s, "Notify wait", "First wait for a NOTIFY answer.", "2s").advanced(true).build());
		ret.add(list(PROP_SECONDARY_ZONES, s, "Secondary zones", "Zones this server copies from a primary.").build());
		ret.add(text(PROP_PRIMARY_ADDRESS, s, "Primary address", "Where the secondary zones come from: address[:port].").build());
		ret.add(text(PROP_PRIMARY_TSIG_KEY, s, "Primary key", "TSIG key name used with the primary.").advanced(true).build());
		ret.add(list(PROP_UPDATE_KEYS, s, "Update keys", "TSIG key names whose signed updates may change zones.").build());
		ret.add(list(PROP_UPDATE_ALLOW, s, "May update unsigned", "Addresses allowed to send unsigned updates.").advanced(true).build());
		ret.add(path(PROP_TSIG_KEY_FILE, s, "TSIG key file", "A file of keys, one 'name algorithm secret' per line.").build());
		ret.add(setting(PROP_TSIG_KEYS, SettingType.SECRET, s, "TSIG keys", "Keys given here instead of, or as well as, the key file.").advanced(true).build());
		ret.add(span(PROP_TSIG_FUDGE, s, "TSIG clock difference", "Largest clock difference accepted. A number alone is seconds.", "5m")
				.unit(TimeUnit.SECONDS).advanced(true).build());

		s = "DNSSEC";
		ret.add(text(PROP_DNSSEC_KEY_DIR, s, "Key folder", "The zones' keys. Empty: the zone folder.").build());
		ret.add(span(PROP_DNSSEC_VALIDITY, s, "Signature lifetime", "A number alone is seconds.", "14d").unit(TimeUnit.SECONDS).build());
		ret.add(list(PROP_DNSSEC_NSEC3, s, "NSEC3 zones", "Zones signed with NSEC3, or * for all.").advanced(true).build());
		ret.add(number(PROP_DNSSEC_NSEC3_ITERATIONS, s, "NSEC3 iterations", "Extra hash iterations.", "0").min(0).max(100).advanced(true).build());
		ret.add(text(PROP_DNSSEC_NSEC3_SALT, s, "NSEC3 salt", "In hex, or - for none.").advanced(true).build());

		s = "Answers";
		ret.add(flag(PROP_JDNS_RA, s, "Recursion", "Look up names this server has no zone for.", "true").build());
		ret.add(flag(PROP_ZONE_CUT_REFERRALS, s, "Refer at delegations", "Answer names below a delegation with a referral.", "true").advanced(true).build());
		ret.add(flag(PROP_REPORT_AUTHORIZATIONS, s, "DMARC report authorizations", "Answer them for listed domains.", "true").advanced(true).build());
		ret.add(number(PROP_UDP_MAX_RESPONSE, s, "Largest UDP answer", "Bytes. Longer answers are truncated.", "512").min(512).advanced(true).build());
		ret.add(number(PROP_EDNS_UDP_SIZE, s, "EDNS UDP size", "Bytes offered to clients that use EDNS.",
				String.valueOf(Edns.DEFAULT_UDP_SIZE)).min(512).advanced(true).build());
		ret.add(number(PROP_UDP_PROC_COUNT, s, "UDP threads", "Threads that read UDP requests.", "10").min(1).advanced(true).build());
		ret.add(flag(PROP_DEBUG, s, "Debug", "Extra debug output.", "true").advanced(true).build());
		ret.add(path(UDPProsessor.PROP_UDP_DUMP_FILE, s, "UDP dump file", "UDP packets are written to it, to look into a problem.").advanced(true).build());

		//  The resolver, which looks names up for this server. Its defaults are in Resolver and ResolverThread.
		s = "Recursion";
		ret.add(number(Resolver.PROP_RESOLVER_COUNT, s, "Resolver threads", "Threads that look names up.", "10").min(0).advanced(true).build());
		ret.add(number(ResolverThread.PROP_RESOLVER_BACKLOG, s, "Lookup queue", "Lookups that may wait for a resolver thread.",
				String.valueOf(ResolverThread.DEFAULT_MAX_BACKLOG)).advanced(true).build());
		ret.add(span(ResolverThread.PROP_RESOLVER_MAX_QUEUE_AGE, s, "Longest wait in the queue", "A lookup that waited longer is dropped.", "3s").advanced(true).build());
		ret.add(flag(ResolverThread.PROP_RESOLVER_VIRTUAL_THREADS, s, "Virtual threads", "Run the resolver on virtual threads.", null).advanced(true).build());
		ret.add(span(Resolver.PROP_RESOLVE_TIMEOUT, s, "Lookup time limit", "The most time one lookup may take.", null).advanced(true).build());
		ret.add(number(Resolver.PROP_MAX_DELEGATIONS, s, "Delegations kept", "The most delegations remembered.", null).advanced(true).build());
		ret.add(span(Resolver.PROP_DELEGATION_MAX_AGE, s, "Delegation age", "The longest a delegation is remembered.", null).advanced(true).build());
		ret.add(number(Resolver.PROP_MAX_CACHE_ENTRIES, s, "Cache entries", "The most answers cached.", null).advanced(true).build());
		ret.add(span(Resolver.PROP_MAX_DNS_CACHE_AGE, s, "Cache age", "The longest an answer is cached.", null).advanced(true).build());
		ret.add(span(Resolver.PROP_MAX_NEGATIVE_TTL, s, "Cache age of \"no such name\"", "A number alone is seconds.", null)
				.unit(TimeUnit.SECONDS).advanced(true).build());
		ret.add(span(Resolver.PROP_CACHE_SWEEP_INTERVAL, s, "Cache clean interval", "How often expired answers are removed.", "60s").advanced(true).build());
		ret.add(span(Resolver.PROP_UPSTREAM_HOLD_OFF_MIN, s, "Shortest pause for a silent server", "A server that doesn't answer is left alone at least this long.", null).advanced(true).build());
		ret.add(span(Resolver.PROP_UPSTREAM_HOLD_OFF_MAX, s, "Longest pause for a silent server", "A server that keeps failing is left alone this long.", null).advanced(true).build());
		ret.add(flag(Resolver.PROP_DNSSEC_VALIDATION, s, "DNSSEC validation", "Check the signatures of looked up answers.", "false").build());
		ret.add(path(Resolver.PROP_DNSSEC_TRUST_ANCHORS, s, "Trust anchors file", "Empty: the root's. A relative path is in the DNS folder.").advanced(true).build());
		return ret;
	}

	private SettingDescriptor.Builder setting(String property, SettingType type, String section, String label, String description) {
		return SettingDescriptor.builder(property.substring("parley.dns.".length()), type)
				.section(section)
				.label(label)
				.description(description)
				.setter(value -> give(property, value))
				.getter(() -> {
					String ret = getProperty(property);
					return ret == null ? "" : ret;
				});
	}

	private SettingDescriptor.Builder text(String property, String section, String label, String description) {
		return setting(property, SettingType.TEXT, section, label, description);
	}

	private SettingDescriptor.Builder list(String property, String section, String label, String description) {
		return setting(property, SettingType.LIST, section, label, description);
	}

	private SettingDescriptor.Builder path(String property, String section, String label, String description) {
		return setting(property, SettingType.FILE_PATH, section, label, description);
	}

	private SettingDescriptor.Builder number(String property, String section, String label, String description, String def) {
		return setting(property, SettingType.WHOLE_NUMBER, section, label, description).defaultValue(def);
	}

	private SettingDescriptor.Builder span(String property, String section, String label, String description, String def) {
		return setting(property, SettingType.TIME_SPAN, section, label, description).defaultValue(def).min(0);
	}

	private SettingDescriptor.Builder flag(String property, String section, String label, String description, String def) {
		return setting(property, SettingType.TRUE_FALSE, section, label, description).defaultValue(def);
	}

	// ------------------------------------------------------------------ logging and status

	//  setState is called several times per query, so it only stores
	//  references; the text is built when someone asks (admin status).
	private static final class State {
		final String text;
		final Object detail;
		final long time = System.currentTimeMillis();
		State(String text, Object detail) {
			this.text = text;
			this.detail = detail;
		}
	}
	private volatile State state = new State("Not Started", null);

	public void log(String msg) {
		logDebug(msg);
	}

	/** Debug log entry whose text is only built when debug logging is enabled. */
	public void log(java.util.function.Supplier<String> msg) {
		logDebug(msg);
	}

	public void log(String msg, Throwable e1) {
		logError(msg,e1);
	}

	public void log(Exception ex,String msg) {
		logError(msg,ex);
	}

	public String getState() {
		State s = state;
		StringBuilder ret = new StringBuilder(s.text);
		if( s.detail != null ) {
			ret.append(':').append(s.detail);
		}
		return ret.append(' ').append(new java.util.Date(s.time)).toString();
	}

	public void setState(String newState) {
		state = new State(newState, null);
	}

	/** Like setState(String) but detail.toString() is only called if the state is displayed. */
	public void setState(String newState, Object detail) {
		state = new State(newState, detail);
	}
}
