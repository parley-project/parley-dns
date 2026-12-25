package us.bringardner.parley.dns.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import us.bringardner.parley.dns.TestFiles;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.logging.testing.ErrorsExpected;
import us.bringardner.parley.net.server.AdminRequestConsumer;

/** DNS records handed over by another server, on the local and the memory file system. */
@ErrorsExpected
public class TestDnsRecordRequests {

	@TempDir
	Path tmp;

	private final Map<String, String> saved = new LinkedHashMap<>();
	private FileSource dir;
	private DnsServer server;

	private void start(String fileSystem) throws Exception {
		dir = TestFiles.folder(fileSystem, tmp);
		dir = TestFiles.newFolder(dir, "dnsweb");
		TestFiles.write(dir.getChild("primary.test.txt"), TestInheritedZones.primary(10, ""));
		TestFiles.write(dir.getChild("child.test.txt"), TestInheritedZones.child(5, ""));
		TestFiles.write(dir.getChild("shared.zone"), TestInheritedZones.primary(10, ""));
		set(DnsServer.PROP_ZONE_DIR, TestFiles.setting(dir));
		set(DnsServer.PROP_SHARED_ZONE, TestFiles.setting(dir.getChild("shared.zone")));
		set(DnsServer.PROP_DEFAULT_ZONE, "primary.test");
		server = new DnsServer();
		server.loadZones();
	}

	private void set(String key, String value) {
		saved.put(key, System.getProperty(key));
		System.setProperty(key, value);
	}

	@AfterEach
	public void cleanup() {
		if (server != null) {
			server.stop();
		}
		saved.forEach((k, v) -> {
			if (v == null) {
				System.clearProperty(k);
			} else {
				System.setProperty(k, v);
			}
		});
	}

	private void take(String details) {
		AdminRequestConsumer c = server.getAdminRequestConsumer();
		assertNotNull(c);
		c.consume("dns.record", details, "alice");
	}

	private List<String> data(String domain, String name) {
		return Arrays.stream(new DnsServerManagement(server).getRecords(domain))
				.filter(r -> r.getName().replaceAll("\\.$", "").equals(name) && r.getType().equals("TXT"))
				.map(DnsRecordInfo::getData).collect(java.util.stream.Collectors.toList());
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL, TestFiles.MEMORY })
	public void aRecordGoesIntoTheDefaultRecordsOnce(String fs) throws Exception {
		start(fs);
		assertEquals(Set.of("dns.record"), server.getAdminRequestConsumer().getConsumedLabels());
		// longer than one string of a text record can be, with a semicolon, which starts a comment in a zone file
		String key = "v=DKIM1; k=rsa; p=" + "MIIBIjANBgkq".repeat(35);
		String details = "name: mx1._domainkey\ntype: TXT\nvalue: " + key;
		take(details);
		List<String> served = data("child.test", "mx1._domainkey.child.test");
		assertEquals(1, served.size(), served.toString());
		assertEquals(key, served.get(0).replace("\" \"", "").replace("\"", ""));

		String file = TestFiles.read(dir.getChild("shared.zone"));
		take(details);
		assertEquals(file, TestFiles.read(dir.getChild("shared.zone")), "there already: nothing changes");

		assertThrows(IllegalStateException.class, () -> take("name: mx1._domainkey\ntype: TXT\nvalue: v=DKIM1; p=other"));
		assertEquals(file, TestFiles.read(dir.getChild("shared.zone")));
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL, TestFiles.MEMORY })
	public void aRecordForEveryDomainReachesThoseWithoutTheDefaultRecords(String fs) throws Exception {
		start(fs);
		String details = "name: note\ntype: TXT\nvalue: hello";
		assertEquals(0, data("primary.test", "note.primary.test").size());
		take(details);
		assertEquals(1, data("primary.test", "note.primary.test").size(), "it has records of its own only");
		assertEquals(1, data("child.test", "note.child.test").size(), "it uses the default records");
		take(details);
		assertEquals(1, data("primary.test", "note.primary.test").size());

		// a different one in a domain is left, and said; the rest are done
		take("domain: primary.test\nname: other\ntype: TXT\nvalue: mine");
		IllegalStateException e = assertThrows(IllegalStateException.class, () -> take("name: other\ntype: TXT\nvalue: all"));
		assertTrue(e.getMessage().startsWith("Added, but not for primary.test ("), e.getMessage());
		assertEquals(1, data("child.test", "other.child.test").size());
		assertEquals(1, data("primary.test", "other.primary.test").size());
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL, TestFiles.MEMORY })
	public void aRecordForOneDomain(String fs) throws Exception {
		start(fs);
		String file = TestFiles.read(dir.getChild("shared.zone"));
		String details = "domain: child.test\nname: note\ntype: TXT\nttl: 600\nvalue: say \"hi\"";
		take(details);
		take(details);
		assertEquals(1, data("child.test", "note.child.test").size());
		assertEquals(file, TestFiles.read(dir.getChild("shared.zone")));
		assertThrows(IllegalArgumentException.class, () -> take("domain: none.test\nname: a\ntype: TXT\nvalue: x"));
	}

	@ParameterizedTest
	@ValueSource(strings = { TestFiles.LOCAL })
	public void whatIsNotARecordIsRefused(String fs) throws Exception {
		start(fs);
		for (String details : new String[] { "", "name: a\ntype: TXT", "name: a\ntype: A\nvalue: nowhere",
				"name: a\ntype: SOA\nvalue: x", "name: a\ntype: TXT\nvalue: x\nextra: y" }) {
			assertThrows(IllegalArgumentException.class, () -> take(details), details);
		}
		assertThrows(IllegalArgumentException.class, () -> server.getAdminRequestConsumer().consume("other", "", "alice"));
		// a server that gets zones from a primary takes none
		server.setSecondaryZones("elsewhere.test", "127.0.0.1:1", null, 100);
		assertTrue(server.getAdminRequestConsumer() == null);
	}
}
