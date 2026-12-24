package us.bringardner.parley.dns.server;

import static us.bringardner.parley.dns.DNS.SOA;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import us.bringardner.parley.dns.RR;
import us.bringardner.parley.dns.Soa;
import us.bringardner.parley.files.FileSource;

/**
 * Turns a domain's use of the default records on or off, by writing its zone file.
 * <p>
 * Off: the file gets a copy of everything served now, without $INHERIT, so later changes to the
 * default records don't reach the domain. On: the file gets the $INHERIT line again and keeps only
 * the records that differ from the defaults; those the same as a default follow the defaults again.
 * The serial served goes up by one either way. The file replaced is kept as {@code <file>.previous}.
 */
class DefaultRecordsSwitch {

	private DefaultRecordsSwitch() {
	}

	static void set(DnsServer server, String domain, boolean use) throws IOException {
		synchronized (server) {
			Zone zone = server.getZone(domain);
			if (zone == null) {
				throw new IllegalStateException("The DNS server has no zone " + domain);
			}
			String why = server.refusedZone(domain, null);
			if (why != null) {
				throw new IllegalStateException("The zone " + domain + " can't be changed here: " + why);
			}
			if (zone.isInherited() == use) {
				return;
			}
			Zone own = zone.getOwn();
			FileSource file = own.getMasterFile();
			if (file == null) {
				throw new IllegalStateException("The zone " + domain + " has no zone file");
			}
			int served = zone.getSoa().getSerial();
			List<RR> records = new ArrayList<RR>();
			StringBuilder text = new StringBuilder("; ").append(domain).append(use
					? ": the default records, with this domain's own added or overriding them (by name and type)\n$INHERIT\n"
					: ": this domain's own records; it doesn't use the default records\n");
			int serial;
			if (use) {
				if (zone.getSigned() != null) {
					throw new IllegalStateException(domain + " is DNSSEC signed; a domain using the default records can't be signed");
				}
				SharedZone defaults = server.getSharedZone();
				if (defaults == null || !defaults.isReady()) {
					throw new IllegalStateException("There are no default records to use: see the DNS server's errors");
				}
				Zone parent = defaults.under(domain, server.getZoneDirectory());
				Map<String, Set<String>> theirs = sets(records(parent));
				Map<String, Set<String>> ours = sets(records(own));
				for (RR rr : records(own)) {
					String set = setKey(rr);
					if (!ours.get(set).equals(theirs.get(set))) {
						records.add(rr);
					}
				}
				//  served = own + default records
				serial = served + 1 - parent.getSoa().getSerial();
				if (serial == 0) {
					serial = 1;
				}
			} else {
				records = records(zone.getUnsigned());
				serial = served + 1;
			}
			Soa soa = own.getSoa();
			text.append(dot(domain)).append(' ').append(soa.getTTL()).append(" IN SOA ").append(dot(soa.getMname())).append(' ')
					.append(dot(soa.getRname())).append(" ( ").append(Integer.toUnsignedString(serial)).append(' ')
					.append(soa.getRefreash()).append(' ').append(soa.getRetry()).append(' ').append(soa.getExpire()).append(' ')
					.append(soa.getMinimum()).append(" )\n");
			for (RR rr : records) {
				text.append(Zone.recordLine(rr)).append('\n');
			}
			//  read back before writing: a record that would come out differently stops the change
			Zone check = new Zone(file, text.toString());
			if (!sets(records(check)).equals(sets(records))) {
				throw new IllegalStateException("A record of " + domain + " can't be written to a zone file as it is; nothing was changed");
			}
			FileSource journal = own.getJournalFile();
			ZoneEditor.replaceZone(file, text.toString());
			//  its changes are in the new file
			if (journal != null && journal.exists() && !journal.renameTo(DnsFiles.sibling(journal, ".old"), true)) {
				server.logError("Can't set aside the journal " + journal);
			}
			server.loadZones();
		}
	}

	private static List<RR> records(Zone zone) {
		List<RR> ret = new ArrayList<RR>();
		for (List<RR> list : zone.getRrs()) {
			for (RR rr : list) {
				if (rr.getType() != SOA && !Zone.isNotInherited(rr.getType())) {
					ret.add(rr);
				}
			}
		}
		return ret;
	}

	/** The name and type of a record: what a domain's records override the defaults by */
	private static String setKey(RR rr) {
		String n = rr.getName();
		if (n.endsWith(".")) {
			n = n.substring(0, n.length() - 1);
		}
		return n.toLowerCase(java.util.Locale.ROOT) + " " + rr.getType();
	}

	private static Map<String, Set<String>> sets(List<RR> records) {
		Map<String, Set<String>> ret = new HashMap<String, Set<String>>();
		for (RR rr : records) {
			ret.computeIfAbsent(setKey(rr), k -> new TreeSet<String>()).add(Zone.recordKey(rr) + " " + rr.getTTL());
		}
		return ret;
	}

	private static String dot(String n) {
		return n.endsWith(".") ? n : n + ".";
	}
}
