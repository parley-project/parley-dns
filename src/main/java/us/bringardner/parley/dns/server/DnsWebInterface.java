package us.bringardner.parley.dns.server;

import java.io.IOException;
import java.io.InputStream;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import us.bringardner.parley.dns.ByteBuffer;
import us.bringardner.parley.dns.DNS;
import us.bringardner.parley.dns.Message;
import us.bringardner.parley.dns.RR;
import us.bringardner.parley.dns.Utility;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.json.JsonException;
import us.bringardner.parley.json.PlainJson;
import us.bringardner.parley.net.server.WebInterface;

/**
 * The DNS server's web page: its zones, the records each serves (its own and the default records
 * it uses), the default records, and
 * a new zone that inherits it. A record change is applied as a dynamic update is (journaled, secondaries told) without
 * a TSIG key, the host having decided who may make it; the shared zone's file and a new zone's file are written by
 * {@link ZoneEditor}, and the zones read again.
 * <p>
 * Requests, their answers JSON:
 * <ul>
 * <li>{@code GET /status}, {@code POST /reload}</li>
 * <li>{@code GET /zones/<name>}; {@code POST /zones/<name>} makes it</li>
 * <li>{@code POST /zones/<name>/add} {@code {name,type,ttl,values}}, {@code change}
 * {@code {name,type,data,newName,newType,ttl,newData}}, {@code delete} {@code {name,type,data}}</li>
 * <li>{@code GET /shared}; {@code POST /shared/add}, {@code change}, {@code delete}, as for a zone</li>
 * </ul>
 */
class DnsWebInterface implements WebInterface {

	private static final int CLASS_ANY = 255;
	private static final int CLASS_NONE = 254;
	private static final SecureRandom IDS = new SecureRandom();

	private final DnsServer server;
	private final DnsServerManagement view;

	DnsWebInterface(DnsServer server) {
		this.server = server;
		this.view = new DnsServerManagement(server);
	}

	@Override
	public byte[] resource(String name) {
		if (!SCRIPT.equals(name) && !STYLES.equals(name)) {
			return null;
		}
		try (InputStream in = DnsWebInterface.class.getResourceAsStream("web/" + name)) {
			return in == null ? null : in.readAllBytes();
		} catch (IOException e) {
			server.logError("Can't read the page file " + name, e);
			return null;
		}
	}

	@Override
	public String call(String method, String path, String body, String user) {
		// the JSON implementation is found through the context class loader: this server's, which sees it also when
		// the server came from a plugin folder and the thread that calls did not
		Thread thread = Thread.currentThread();
		ClassLoader callers = thread.getContextClassLoader();
		thread.setContextClassLoader(DnsWebInterface.class.getClassLoader());
		try {
			return PlainJson.write(answer(method, path == null ? "" : path, body, from(user)));
		} catch (IOException e) {
			throw new IllegalStateException(String.valueOf(e.getMessage()));
		} catch (RuntimeException e) {
			if (e instanceof IllegalArgumentException || e instanceof IllegalStateException) {
				// plain exceptions, which a caller through JMX can read
				throw e instanceof IllegalArgumentException ? new IllegalArgumentException(e.getMessage())
						: new IllegalStateException(e.getMessage());
			}
			server.logError("The web request " + method + " " + path + " failed", e);
			throw new IllegalStateException("The request failed, see the DNS server's log: " + e);
		} finally {
			thread.setContextClassLoader(callers);
		}
	}

	/** Who makes a change, for the journal (a comment line) and the log: no control characters */
	private static String from(String user) {
		return "web page user " + (user == null || user.isEmpty() ? "unknown" : user.replaceAll("\\p{Cntrl}", "?"));
	}

	private Object answer(String method, String path, String body, String from) throws IOException, JsonException {
		boolean get = "GET".equals(method);
		boolean post = "POST".equals(method);
		String[] p = path.replaceAll("^/+|/+$", "").split("/");
		if (p.length == 1 && get && p[0].equals("status")) {
			return status();
		}
		if (p.length == 1 && post && p[0].equals("reload")) {
			log(from + ": reload the zones");
			server.loadZones();
			return status();
		}
		if (p[0].equals("shared")) {
			if (p.length == 1 && get) {
				return shared();
			}
			if (p.length == 2 && post) {
				changeShared(p[1], PlainJson.parseObject(body), from);
				return shared();
			}
		}
		if (p[0].equals("zones") && p.length >= 2) {
			String d = norm(p[1]);
			if (p.length == 2 && get) {
				return zone(d);
			}
			if (p.length == 2 && post) {
				log(from + ": make the zone " + d);
				createZone(d);
				return zone(d);
			}
			if (p.length == 3 && post && p[2].equals("defaults")) {
				Object use = PlainJson.parseObject(body).get("use");
				if (!(use instanceof Boolean)) {
					throw new IllegalArgumentException("use is true or false");
				}
				log(from + ": zone " + d + (Boolean.TRUE.equals(use) ? " uses" : " no longer uses") + " the default records");
				DefaultRecordsSwitch.set(server, d, (Boolean) use);
				return zone(d);
			}
			if (p.length == 3 && post) {
				changeZone(d, p[2], PlainJson.parseObject(body), from);
				return zone(d);
			}
		}
		throw new IllegalArgumentException("Nothing answers " + method + " " + path);
	}

	private void log(String line) {
		server.logInfo("DNS " + line);
	}

	// ---- what is served ----

	private Map<String, Object> status() {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("state", view.getState());
		m.put("port", view.getTcpPort());
		m.put("recursion", view.isRecursionAvailable());
		m.put("zoneDirectory", view.getZoneDirectory());
		m.put("sharedZone", view.getSharedZoneFile());
		m.put("errors", List.of(view.getErrors()));
		List<Object> zones = new ArrayList<>();
		for (DnsZoneInfo z : view.getZones()) {
			zones.add(info(z));
		}
		m.put("zones", zones);
		return m;
	}

	private static Map<String, Object> info(DnsZoneInfo z) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("name", z.getName());
		m.put("inheritFrom", z.getInheritFrom());
		m.put("serial", z.getSerial());
		m.put("ownSerial", z.getOwnSerial());
		m.put("records", z.getRecords());
		m.put("ownRecords", z.getOwnRecords());
		m.put("signed", z.isSigned());
		return m;
	}

	private DnsZoneInfo find(String d) {
		for (DnsZoneInfo z : view.getZones()) {
			if (norm(z.getName()).equals(d)) {
				return z;
			}
		}
		return null;
	}

	/** The record types that can be added and changed, each with an example of its data */
	private List<Object> types() {
		List<Object> ret = new ArrayList<>();
		for (DnsRecordType t : view.getRecordTypes()) {
			if (t.isEditable()) {
				Map<String, Object> m = new LinkedHashMap<>();
				m.put("name", t.getName());
				m.put("example", t.getExample());
				ret.add(m);
			}
		}
		return ret;
	}

	private static Map<String, Object> record(DnsRecordInfo r) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("name", r.getName());
		m.put("type", r.getType());
		m.put("ttl", r.getTtl());
		m.put("data", r.getData());
		m.put("inherited", r.isInherited());
		return m;
	}

	private Map<String, Object> zone(String d) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("domain", d);
		DnsZoneInfo z = find(d);
		m.put("exists", z != null);
		m.put("types", types());
		if (z == null) {
			return m;
		}
		m.putAll(info(z));
		m.put("readOnly", server.refusedZone(d, null));
		List<Object> records = new ArrayList<>();
		for (DnsRecordInfo r : view.getRecords(d)) {
			records.add(record(r));
		}
		m.put("records", records);
		return m;
	}

	private Map<String, Object> shared() throws IOException {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("file", sharedFile().getAbsolutePath());
		List<Object> records = new ArrayList<>();
		try {
			for (DnsRecordInfo r : view.getSharedRecords()) {
				records.add(record(r));
			}
		} catch (IOException | RuntimeException e) {
			throw e;
		} catch (Exception e) {
			throw new IllegalStateException(e.getMessage(), e);
		}
		m.put("records", records);
		m.put("types", types());
		return m;
	}

	// ---- zone files ----

	private FileSource sharedFile() {
		SharedZone s = server.getSharedZone();
		if (s == null) {
			throw new IllegalStateException("There are no default records (" + DnsServer.PROP_SHARED_ZONE + "): see the DNS server's errors");
		}
		return s.getFile();
	}

	private void changeShared(String op, Map<String, Object> q, String from) throws IOException, JsonException {
		FileSource f = sharedFile();
		log(from + ": default records " + op + " " + q);
		synchronized (server) {
			switch (op) {
			case "add":
				ZoneEditor.addShared(f, text(q, "name"), text(q, "type"), ttl(q), values(q));
				break;
			case "change":
				ZoneEditor.changeShared(f, text(q, "name"), text(q, "type"), text(q, "data"), text(q, "newName"),
						text(q, "newType"), ttl(q), text(q, "newData"));
				break;
			case "delete":
				ZoneEditor.deleteShared(f, text(q, "name"), text(q, "type"), text(q, "data"));
				break;
			default:
				throw new IllegalArgumentException("A record is added, changed or deleted, not " + op);
			}
			// served at once
			server.loadZones();
		}
	}

	/** Make the zone's file: it uses every default record */
	private void createZone(String d) throws IOException {
		synchronized (server) {
			DnsZoneInfo z = find(d);
			if (z != null) {
				throw new IllegalArgumentException(z.getFile() == null ? d + " is served already: it is one of the system's domains, using the"
						+ " default records" : "Zone " + d + " exists already");
			}
			String why = server.refusedZone(d, null);
			if (why != null) {
				throw new IllegalStateException("The zone " + d + " can't be made here: " + why);
			}
			FileSource dir = server.getZoneDirectory();
			if (dir == null) {
				throw new IllegalStateException("The DNS server has no zone directory");
			}
			FileSource file = ZoneEditor.createInheriting(dir, sharedFile(), d);
			boolean served = false;
			try {
				server.loadZones();
				served = find(d) != null;
			} finally {
				if (!served) {
					file.delete();
				}
			}
			if (!served) {
				server.loadZones();
				throw new IllegalStateException("The zone didn't load, so its file was removed again; see the DNS server's errors");
			}
		}
	}

	// ---- records, changed as a dynamic update changes them ----

	private void changeZone(String d, String op, Map<String, Object> q, String from) throws IOException, JsonException {
		log(from + ": zone " + d + " " + op + " " + q);
		// one change at a time: what is read here is what the update changes
		synchronized (server) {
			if (find(d) == null) {
				throw new IllegalStateException("The DNS server has no zone " + d);
			}
			String why = server.refusedZone(d, null);
			if (why != null) {
				throw new IllegalStateException("The records of " + d + " can't be changed here: " + why);
			}
			switch (op) {
			case "add":
				addRecords(d, text(q, "name"), text(q, "type"), ttl(q), values(q), from);
				break;
			case "change":
				changeRecord(d, text(q, "name"), text(q, "type"), text(q, "data"), text(q, "newName"), text(q, "newType"), ttl(q),
						text(q, "newData"), from);
				break;
			case "delete":
				deleteRecord(d, text(q, "name"), text(q, "type"), text(q, "data"), from);
				break;
			default:
				throw new IllegalArgumentException("A record is added, changed or deleted, not " + op);
			}
		}
	}

	/** Add records (one per value) of a type at a name; those the zone has of its own stay, the TTL becomes the set's */
	private void addRecords(String d, String name, String type, long ttl, List<String> values, String from) throws IOException {
		String owner = owner(name, d);
		String t = checkType(type);
		if (t.equals("SOA")) {
			throw new IllegalArgumentException("A zone has one SOA: change it instead");
		}
		List<String> all = ownValues(d, owner, t, null);
		boolean any = false;
		for (String v : values) {
			if (v != null && !v.trim().isEmpty()) {
				all.add(v.trim());
				any = true;
			}
		}
		if (!any) {
			throw new IllegalArgumentException("No value to add");
		}
		Message m = update(d);
		replaceSet(m, owner, t, ttl, all);
		send(d, m, from);
	}

	/** Replace one of the zone's own records with another: any name, type, TTL and data, in one update */
	private void changeRecord(String d, String name, String type, String data, String newName, String newType, long ttl, String newData,
			String from) throws IOException {
		String owner = owner(name, d);
		String t = checkType(type);
		String nOwner = owner(newName, d);
		String nt = checkType(newType);
		if (newData.trim().isEmpty()) {
			throw new IllegalArgumentException("The record needs data");
		}
		if (t.equals("SOA") || nt.equals("SOA")) {
			if (!t.equals(nt) || !nOwner.equals(d)) {
				throw new IllegalArgumentException("The SOA stays the zone's SOA, at @");
			}
			changeSoa(d, ttl, newData.trim(), from);
			return;
		}
		requireOwn(d, owner, t, data);
		Message m = update(d);
		m.getAuthority().add(deletion(owner, t, data));
		List<String> values = ownValues(d, nOwner, nt, owner.equals(nOwner) && t.equals(nt) ? data : null);
		values.add(newData.trim());
		replaceSet(m, nOwner, nt, ttl, values);
		send(d, m, from);
	}

	/** The new SOA, its serial raised past the zone's own (the one served adds the shared zone's) when it isn't higher */
	private void changeSoa(String d, long ttl, String data, String from) throws IOException {
		DnsZoneInfo z = find(d);
		long own = z.getOwnSerial();
		long served = z.getSerial();
		String[] f = data.split("\\s+");
		if (f.length != 7) {
			throw new IllegalArgumentException("An SOA is: primary-server mailbox serial refresh retry expire minimum");
		}
		long typed;
		try {
			typed = Long.parseLong(f[2]);
		} catch (NumberFormatException e) {
			throw new IllegalArgumentException("The SOA's serial isn't a number: " + f[2]);
		}
		long next = Math.max(typed - (served - own), own + 1);
		f[2] = Long.toString(next > 0xFFFFFFFFL ? 1 : next);
		Message m = update(d);
		m.getAuthority().add(parse(d, ttl, "SOA", String.join(" ", f)));
		send(d, m, from);
	}

	/** Delete one of the zone's own records (by its data) */
	private void deleteRecord(String d, String name, String type, String data, String from) throws IOException {
		String owner = owner(name, d);
		String t = checkType(type);
		if (t.equals("SOA")) {
			throw new IllegalArgumentException("A zone's SOA can't be deleted");
		}
		requireOwn(d, owner, t, data);
		Message m = update(d);
		m.getAuthority().add(deletion(owner, t, data));
		send(d, m, from);
	}

	private void requireOwn(String d, String owner, String type, String data) {
		for (DnsRecordInfo r : view.getRecords(d)) {
			if (!r.isInherited() && norm(r.getName()).equals(owner) && r.getType().equals(type) && sameData(type, r.getData(), data)) {
				return;
			}
		}
		throw new IllegalStateException(owner + " " + type + " " + data + " isn't one of " + d + "'s own records (changed meanwhile? read it again)");
	}

	/** The data of the zone's own records of a type at a name (without one of them, or none) */
	private List<String> ownValues(String d, String owner, String type, String without) {
		List<String> ret = new ArrayList<>();
		for (DnsRecordInfo r : view.getRecords(d)) {
			if (!r.isInherited() && norm(r.getName()).equals(owner) && r.getType().equals(type)
					&& (without == null || !sameData(type, r.getData(), without))) {
				ret.add(r.getData());
			}
		}
		return ret;
	}

	private static boolean sameData(String type, String data, String value) {
		return SharedZoneText.textData(type) ? data.trim().equals(value.trim()) : norm(data).equals(norm(value));
	}

	/** In an update: the zone's own records of the name and type become these */
	private static void replaceSet(Message m, String owner, String type, long ttl, List<String> values) {
		m.getAuthority().add(empty(owner, typeOf(type), CLASS_ANY));
		Set<String> seen = new LinkedHashSet<>();
		for (String v : values) {
			if (seen.add(v.trim())) {
				m.getAuthority().add(parse(owner, ttl, type, v.trim()));
			}
		}
	}

	private static RR deletion(String owner, String type, String data) {
		RR rr = parse(owner, 0, type, data);
		rr.setDnsClass(CLASS_NONE);
		rr.setTTL(0);
		return rr;
	}

	/** The update goes through its bytes, as one received does */
	private void send(String zone, Message m, String from) throws IOException {
		int rc = server.applyLocalUpdate(new Message(new ByteBuffer(m.toByteArray())), from);
		if (rc != DNS.NOERROR) {
			throw new IllegalStateException("The change to " + zone + " was not made (response code " + rc + "); see the DNS server's log");
		}
	}

	private static int typeOf(String type) {
		for (int i = 0; i < Utility.TYPENAMES.length; i++) {
			if (type.equalsIgnoreCase(Utility.TYPENAMES[i])) {
				return i;
			}
		}
		throw new IllegalArgumentException("Unknown record type " + type);
	}

	private static String checkType(String type) {
		return SharedZoneText.editableType(type);
	}

	/** The owner name in the domain: @ or empty is the domain, a relative name is below it */
	private static String owner(String name, String domain) {
		String n = name == null ? "" : name.trim();
		if (n.isEmpty() || n.equals("@")) {
			return domain;
		}
		String lower = norm(n);
		if (n.endsWith(".") || lower.equals(domain) || lower.endsWith("." + domain)) {
			if (!lower.equals(domain) && !lower.endsWith("." + domain)) {
				throw new IllegalArgumentException(n + " isn't in " + domain);
			}
			return lower;
		}
		return lower + "." + domain;
	}

	private static RR parse(String owner, long ttl, String type, String data) {
		try {
			return Zone.parseRecord(owner + ".", ttl, DNS.IN, typeOf(type), data);
		} catch (RuntimeException e) {
			throw new IllegalArgumentException("Not a valid " + type + " record: " + data + " (" + e.getMessage() + ")");
		}
	}

	private static RR empty(String name, int type, int cls) {
		RR rr = new RR(name, type, cls);
		rr.setRdata(new byte[0]);
		rr.setTTL(0);
		return rr;
	}

	private static Message update(String zone) {
		Message m = new Message();
		m.setQuestion(zone, DNS.SOA, DNS.IN);
		m.setID(IDS.nextInt(0x10000));
		m.getHeader().setOPCODE(DNS.UPDATE);
		return m;
	}

	private static String norm(String name) {
		String n = name == null ? "" : name.trim().toLowerCase(Locale.ROOT);
		while (n.endsWith(".")) {
			n = n.substring(0, n.length() - 1);
		}
		return n;
	}

	// ---- what a request holds ----

	private static String text(Map<String, Object> q, String key) {
		Object v = q.get(key);
		return v == null ? "" : String.valueOf(v);
	}

	private static long ttl(Map<String, Object> q) {
		try {
			long t = Long.parseLong(text(q, "ttl").trim());
			if (t >= 0 && t <= Integer.MAX_VALUE) {
				return t;
			}
		} catch (NumberFormatException e) {
			// said below
		}
		throw new IllegalArgumentException("The TTL is a number of seconds, not '" + text(q, "ttl") + "'");
	}

	private static List<String> values(Map<String, Object> q) {
		List<String> ret = new ArrayList<>();
		if (q.get("values") instanceof List) {
			for (Object o : (List<?>) q.get("values")) {
				ret.add(String.valueOf(o));
			}
		}
		return ret;
	}
}
