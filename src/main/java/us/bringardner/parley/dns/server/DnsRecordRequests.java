package us.bringardner.parley.dns.server;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import us.bringardner.parley.dns.DNS;
import us.bringardner.parley.dns.Txt;
import us.bringardner.parley.json.JsonException;
import us.bringardner.parley.net.server.AdminRequestConsumer;

/**
 * Takes a DNS record another server hands over through the admin. The details of the label {@value #LABEL} are lines of
 * {@code key: value}, which a person can read and copy into DNS held elsewhere:
 * <pre>
 * name: mx1._domainkey         required; relative to the domain, @ for the domain itself
 * type: TXT                    required
 * value: v=DKIM1; k=rsa; p=... required; for TXT and SPF the plain text (no quotes, any length), else as in a zone file
 * ttl: 3600                    optional, seconds
 * domain: example.com          optional; without it the record is for every domain
 * </pre>
 * A record for every domain goes into the default records, and into the records of each listed domain that does not use
 * them (with no list, of each such zone that isn't a reverse one).
 * A record that is there already counts as done. One of the same name and type with another value is refused, for a
 * person to sort out on the DNS page. The changes are made as the DNS page makes them.
 */
class DnsRecordRequests implements AdminRequestConsumer {

	static final String LABEL = "dns.record";
	private static final String DEFAULT_TTL = "3600";
	private static final Set<String> KEYS = Set.of("name", "type", "value", "ttl", "domain");

	private final DnsServer server;

	DnsRecordRequests(DnsServer server) {
		this.server = server;
	}

	@Override
	public Set<String> getConsumedLabels() {
		return Set.of(LABEL);
	}

	@Override
	public void consume(String label, String details, String user) {
		if (!LABEL.equals(label)) {
			throw new IllegalArgumentException("The DNS server takes " + LABEL + ", not " + label);
		}
		Map<String, String> q = parse(details);
		String name = q.get("name");
		String type = SharedZoneText.editableType(q.get("type"));
		if (type.equals("SOA")) {
			throw new IllegalArgumentException("A zone's SOA can't be handed over");
		}
		boolean text = type.equals("TXT") || type.equals("SPF");
		String value = q.get("value");
		String data = text ? quoted(value) : value;
		String domain = q.getOrDefault("domain", "").toLowerCase(Locale.ROOT).replaceAll("\\.+$", "");

		// the server's class loader, as for the web page: the caller's thread may not see a plugin's classes
		Thread thread = Thread.currentThread();
		ClassLoader callers = thread.getContextClassLoader();
		thread.setContextClassLoader(DnsRecordRequests.class.getClassLoader());
		try {
			// one change at a time: what is looked at here is what is changed
			synchronized (server) {
				Map<String, Object> change = new LinkedHashMap<>();
				change.put("name", name);
				change.put("type", type);
				change.put("ttl", q.getOrDefault("ttl", DEFAULT_TTL));
				change.put("values", List.of(data));
				add(domain, change, user);
				if (domain.isEmpty()) {
					// every domain: those with records of their own only don't get the default ones
					List<String> refused = new ArrayList<>();
					for (String d : withoutDefaults()) {
						try {
							add(d, change, user);
						} catch (IllegalStateException | IllegalArgumentException | IOException e) {
							refused.add(d + " (" + e.getMessage() + ")");
						}
					}
					if (!refused.isEmpty()) {
						throw new IllegalStateException("Added, but not for " + String.join(", ", refused));
					}
				}
			}
		} catch (IOException e) {
			throw new IllegalStateException(String.valueOf(e.getMessage()));
		} finally {
			thread.setContextClassLoader(callers);
		}
	}

	/** add the record to the default records (an empty domain) or to a domain's own, unless it is there already */
	private void add(String domain, Map<String, Object> change, String user) throws IOException {
		String name = (String) change.get("name");
		String type = (String) change.get("type");
		String data = (String) ((List<?>) change.get("values")).get(0);
		boolean other = false;
		for (DnsRecordInfo r : existing(domain, name)) {
			if (r.getType().equals(type)) {
				if (same(type, r.getData(), data)) {
					return;
				}
				other = true;
			}
		}
		if (other) {
			throw new IllegalStateException("There is a different " + type + " record at " + name
					+ " already; change or delete it on the DNS page first");
		}
		DnsWebInterface page = new DnsWebInterface(server);
		try {
			if (domain.isEmpty()) {
				page.changeShared("add", change, DnsWebInterface.from(user));
			} else {
				page.changeZone(domain, "add", change, DnsWebInterface.from(user));
			}
		} catch (JsonException e) {
			throw new IllegalStateException(String.valueOf(e.getMessage()), e);
		}
	}

	/** the domains served that do not get the default records */
	private List<String> withoutDefaults() {
		Set<String> listed = server.getListedDomains();
		List<String> ret = new ArrayList<>();
		server.getZones().forEach((key, zone) -> {
			String d = key.toLowerCase(Locale.ROOT).replaceAll("\\.+$", "");
			if (zone.getInheritFrom() == null && (listed.isEmpty() ? !d.endsWith(".arpa") : listed.contains(d))) {
				ret.add(d);
			}
		});
		java.util.Collections.sort(ret);
		return ret;
	}

	/** the records at the name, of the default records or of a domain (its own and those it gets from the default ones) */
	private List<DnsRecordInfo> existing(String domain, String name) {
		DnsServerManagement view = new DnsServerManagement(server);
		try {
			if (domain.isEmpty()) {
				String n = name.equals("@") ? name : name.toLowerCase(Locale.ROOT);
				return java.util.Arrays.stream(view.getSharedRecords()).filter(r -> r.getName().equalsIgnoreCase(n)).collect(java.util.stream.Collectors.toList());
			}
			String owner = DnsWebInterface.owner(name, domain);
			return java.util.Arrays.stream(view.getRecords(domain))
					.filter(r -> r.getName().replaceAll("\\.+$", "").equalsIgnoreCase(owner)).collect(java.util.stream.Collectors.toList());
		} catch (RuntimeException e) {
			throw e;
		} catch (Exception e) {
			throw new IllegalStateException(String.valueOf(e.getMessage()), e);
		}
	}

	/** text records compare by their text, however it is cut into strings */
	private static boolean same(String type, String a, String b) {
		if (type.equals("TXT") || type.equals("SPF")) {
			return plain(a).equals(plain(b));
		}
		if (SharedZoneText.textData(type)) {
			return a.trim().equals(b.trim());
		}
		return a.trim().replaceAll("\\s+", " ").equalsIgnoreCase(b.trim().replaceAll("\\s+", " "));
	}

	private static String plain(String data) {
		return String.join("", ((Txt) Zone.parseRecord("x.", 0, DNS.IN, DNS.TXT, data)).getStrings());
	}

	/** plain text as the data of a text record: quoted strings of at most 255 bytes */
	private static String quoted(String text) {
		if (text.chars().anyMatch(c -> c < 32 || c > 126)) {
			throw new IllegalArgumentException("A text record's value is printable ASCII");
		}
		StringBuilder ret = new StringBuilder();
		for (int from = 0; from < text.length(); from += 255) {
			String piece = text.substring(from, Math.min(text.length(), from + 255));
			ret.append(from == 0 ? "\"" : " \"").append(piece.replace("\\", "\\\\").replace("\"", "\\\"")).append('"');
		}
		return ret.toString();
	}

	private static Map<String, String> parse(String details) {
		Map<String, String> ret = new LinkedHashMap<>();
		for (String line : String.valueOf(details).split("\\R")) {
			if (line.isBlank()) {
				continue;
			}
			int colon = line.indexOf(':');
			String key = colon < 0 ? "" : line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
			if (!KEYS.contains(key)) {
				throw new IllegalArgumentException("Not a line of a DNS record: " + line);
			}
			if (ret.put(key, line.substring(colon + 1).trim()) != null) {
				throw new IllegalArgumentException("Given twice: " + key);
			}
		}
		for (String key : List.of("name", "type", "value")) {
			if (ret.getOrDefault(key, "").isEmpty()) {
				throw new IllegalArgumentException("The DNS record needs a " + key);
			}
		}
		return ret;
	}
}
