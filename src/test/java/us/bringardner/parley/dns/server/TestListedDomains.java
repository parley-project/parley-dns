package us.bringardner.parley.dns.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.Writer;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.dns.A;
import us.bringardner.parley.dns.ByteBuffer;
import us.bringardner.parley.dns.DNS;
import us.bringardner.parley.dns.Message;
import us.bringardner.parley.dns.RR;
import us.bringardner.parley.dns.TestFiles;
import us.bringardner.parley.dns.Txt;
import us.bringardner.parley.dns.resolve.QueryData;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.logging.testing.ErrorsExpected;

/**
 * parley.dns.domainList: the listed domains (here the mail queue's queue.properties domains=) are
 * served from the shared zone (parley.dns.sharedZone) with no zone file, each under its own name;
 * the shared zone's DKIM record (the shared key) with them; and their DMARC report authorizations
 * from the master zone.
 */
@ErrorsExpected
public class TestListedDomains {

	@TempDir
	static Path tmp;

	/**
	 * A new folder for a test's files: in the @TempDir on the local file system here, on a memory
	 * file system in {@link TestListedDomainsOnMemory}. The server is given its settings with
	 * TestFiles.setting (a filesource: URL for a memory file).
	 */
	protected FileSource folder(String prefix) throws IOException {
		return TestFiles.newFolder(tmp, prefix);
	}

	private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();
	private static final int REFUSED = 5;
	private static final int NXDOMAIN = 3;
	FileSource dir;
	private FileSource keys;
	private FileSource settings;
	DnsServer server;
	private String savedDir;
	private String savedDefault;
	private String savedList;
	private String savedShared;

	static final String DKIM = "mx1._domainkey\tIN\tTXT\t\"v=DKIM1; k=rsa; p=SHARED\"\n";

	@BeforeEach
	public void setup() throws Exception {
		dir = folder("listed");
		keys = folder("listedsettings");
		write(dir.getChild("primary.test.txt"), reportsToPrimary(TestInheritedZones.primary(10, DKIM)));
		write(dir.getChild("child.test.txt"), TestInheritedZones.child(5, ""));
		write(dir.getChild("shared.zone"), reportsToPrimary(TestInheritedZones.primary(10, DKIM)));
		settings = keys.getChild("queue.properties");
		settings("primary.test,child.test,Mail.Example.");
		savedDir = System.getProperty(DnsServer.PROP_ZONE_DIR);
		savedDefault = System.getProperty(DnsServer.PROP_DEFAULT_ZONE);
		savedList = System.getProperty(DnsServer.PROP_DOMAIN_LIST+".file");
		savedShared = System.getProperty(DnsServer.PROP_SHARED_ZONE);
		System.setProperty(DnsServer.PROP_ZONE_DIR, TestFiles.setting(dir));
		System.setProperty(DnsServer.PROP_DEFAULT_ZONE, "primary.test");
		System.setProperty(DnsServer.PROP_DOMAIN_LIST+".file", TestFiles.setting(settings));
		System.setProperty(DnsServer.PROP_SHARED_ZONE, TestFiles.setting(dir.getChild("shared.zone")));
		server = new DnsServer();
		server.loadZones();
		server.setRecursionAvailable(false);
		server.setUpdateAllow("127.0.0.1");
	}

	static final String DMARC = "\"v=DMARC1; p=quarantine; rua=mailto:dmarc@primary.test\"";

	/** The zone's DMARC record sends its aggregate reports to an address at primary.test */
	static String reportsToPrimary(String zone) {
		return zone.replace("\"v=DMARC1; p=quarantine\"", DMARC);
	}

	private void settings(String domains) throws IOException {
		write(settings, "hostname=mx1.primary.test\ndomains="+domains+"\ndkim.shared=primary.test\n");
	}

	@AfterEach
	public void cleanup() {
		restore(DnsServer.PROP_ZONE_DIR, savedDir);
		restore(DnsServer.PROP_DEFAULT_ZONE, savedDefault);
		restore(DnsServer.PROP_DOMAIN_LIST+".file", savedList);
		restore(DnsServer.PROP_SHARED_ZONE, savedShared);
		ZoneNotifier n = server.getNotifier();
		if( n != null ) {
			n.shutdown();
		}

	}

	private static void restore(String key, String value) {
		if( value == null ) {
			System.clearProperty(key);
		} else {
			System.setProperty(key, value);
		}
	}

	private static void write(FileSource f, String text) throws IOException {
		long before = f.exists() ? f.lastModified() : 0;
		try(Writer w = TestFiles.writer(f)) {
			w.write(text);
		}
		//  a reload notices the change by its time stamp
		if( f.lastModified() <= before ) {
			f.setLastModified(before+2000);
		}
	}

	private Message ask(String name, int type) {
		Message q = new Message();
		q.setQuestion(name, type, DNS.IN);
		q.setID(0x1234);
		List<Message> r = server.query(new QueryData(LOOPBACK, 5353, q));
		return new Message(new ByteBuffer(r.get(0).toByteArray()));
	}

	private static List<String> answers(Message m) {
		List<String> ret = new ArrayList<String>();
		for(RR rr : m.getAnswer()) {
			ret.add(strip(rr.getName())+" "+us.bringardner.parley.dns.Utility.TYPENAMES[rr.getType()]+" "+Zone.rdataText(rr));
		}
		Collections.sort(ret);
		return ret;
	}

	private static String txt(Message m) {
		assertEquals(1, m.getAnswerCount(), answers(m).toString());
		return ((Txt) m.getAnswer().get(0)).getText();
	}

	private static String strip(String n) {
		return n.endsWith(".") ? n.substring(0, n.length()-1) : n;
	}

	private int update(String zone, RR add) {
		Message m = new Message();
		m.setQuestion(zone, DNS.SOA, DNS.IN);
		m.setID(4711);
		m.getHeader().setOPCODE(DNS.UPDATE);
		m.getAuthority().add(add);
		QueryData q = new QueryData(LOOPBACK, 5353, new Message(new ByteBuffer(m.toByteArray())));
		Message r = server.query(q).get(0);
		return new Message(new ByteBuffer(r.toByteArray())).getResponseCode();
	}

	@Test
	public void aListedDomainIsServedFromTheSharedZoneWithNoFile() throws Exception {
		Zone z = server.getZone("mail.example");
		assertNotNull(z, "served");
		assertTrue(z.getOwn().isVirtual());
		assertEquals(Zone.SHARED, z.getOwn().getInheritFrom());
		assertFalse(dir.getChild("mail.example.txt").exists(), "no zone file");

		Message m = ask("mail.example", DNS.MX);
		assertEquals(DNS.NOERROR, m.getResponseCode());
		assertTrue(m.isAuthority());
		// relative names in the shared zone's data are the domain's
		assertEquals("[mail.example MX 10 mx1.mail.example.]", answers(m).toString());
		assertEquals("[mx1.mail.example A 10.0.0.25]", answers(ask("mx1.mail.example", DNS.A)).toString());
		// its wildcard, under the domain
		assertEquals("[x.wild.mail.example A 10.0.0.99]", answers(ask("x.wild.mail.example", DNS.A)).toString());
		assertEquals(NXDOMAIN, ask("nothing.mail.example", DNS.A).getResponseCode());
		assertEquals("\"v=spf1 mx -all\"", answers(ask("mail.example", DNS.TXT)).get(0).replace("mail.example TXT ", ""));
		assertEquals("[_dmarc.mail.example TXT "+DMARC+"]", answers(ask("_dmarc.mail.example", DNS.TXT)).toString());
		Message soa = ask("mail.example", DNS.SOA);
		assertEquals(1, soa.getAnswerCount());
		assertEquals("mail.example", strip(soa.getAnswer().get(0).getName()));
		assertEquals("ns1.mail.example", strip(((us.bringardner.parley.dns.Soa)soa.getAnswer().get(0)).getMname()));
		// a negative answer carries the domain's SOA, not the master's
		Message neg = ask("nothing.mail.example", DNS.A);
		assertEquals("mail.example", strip(neg.getAuthority().get(0).getName()));

		// a domain with a zone of its own keeps it; one that isn't listed isn't served
		assertFalse(server.getZone("child.test").getOwn().isVirtual());
		assertEquals(REFUSED, ask("other.example", DNS.MX).getResponseCode());

		// on the admin's DNS page: a zone with no file
		DnsServerManagement mgmt = new DnsServerManagement(server);
		boolean found = false;
		for(DnsZoneInfo i : mgmt.getZones()) {
			if( i.getName().equals("mail.example") ) {
				found = true;
				assertEquals(Zone.SHARED, i.getInheritFrom());
				assertNull(i.getFile());
			}
		}
		assertTrue(found);
	}

	@Test
	public void theSharedZonesDkimRecordIsServedForEveryDomain() throws Exception {
		assertEquals("v=DKIM1; k=rsa; p=SHARED", txt(ask("mx1._domainkey.primary.test", DNS.TXT)));
		assertEquals("v=DKIM1; k=rsa; p=SHARED", txt(ask("mx1._domainkey.mail.example", DNS.TXT)));
		assertEquals("v=DKIM1; k=rsa; p=SHARED", txt(ask("mx1._domainkey.child.test", DNS.TXT)));
		// another change to the settings file, with the same domains, reloads nothing
		write(settings, "hostname=mx2.primary.test\ndomains=primary.test,child.test,Mail.Example.\n");
		assertFalse(server.shouldReloadZones());
	}

	@Test
	public void dmarcReportsAreAuthorized() {
		assertEquals("v=DMARC1", txt(ask("mail.example._report._dmarc.primary.test", DNS.TXT)));
		assertEquals("v=DMARC1", txt(ask("child.test._report._dmarc.primary.test", DNS.TXT)));
		// only for the listed domains
		assertEquals(NXDOMAIN, ask("other.example._report._dmarc.primary.test", DNS.TXT).getResponseCode());
		Message above = ask("_report._dmarc.primary.test", DNS.TXT);
		assertEquals(DNS.NOERROR, above.getResponseCode());
		assertEquals(0, above.getAnswerCount());
		// the master zone's own DMARC record is untouched
		assertEquals("[_dmarc.primary.test TXT "+DMARC+"]", answers(ask("_dmarc.primary.test", DNS.TXT)).toString());
	}

	@Test
	public void onlyWhenTheDomainsDmarcRecordSendsReportsThere() throws Exception {
		// child.test has a zone file: its own DMARC record, reports to another address
		write(dir.getChild("child.test.txt"), TestInheritedZones.child(6, "_dmarc\tIN\tTXT\t\"v=DMARC1; p=none; rua=mailto:reports@elsewhere.example!10m\"\n"));
		server.loadZones();
		assertEquals(NXDOMAIN, ask("child.test._report._dmarc.primary.test", DNS.TXT).getResponseCode(), "its reports go elsewhere");
		assertEquals("v=DMARC1", txt(ask("mail.example._report._dmarc.primary.test", DNS.TXT)), "the shared zone's still come here");

		// ruf= counts too, with a size limit and in capitals
		write(dir.getChild("child.test.txt"), TestInheritedZones.child(7, "_dmarc\tIN\tTXT\t\"v=DMARC1; p=none; ruf=MAILTO:Fail@Primary.Test!5m\"\n"));
		server.loadZones();
		assertEquals("v=DMARC1", txt(ask("child.test._report._dmarc.primary.test", DNS.TXT)));

		// a shared zone with no rua or ruf authorizes nothing
		write(dir.getChild("shared.zone"), TestInheritedZones.primary(11, DKIM));
		server.loadZones();
		assertEquals(NXDOMAIN, ask("mail.example._report._dmarc.primary.test", DNS.TXT).getResponseCode());
	}

	@Test
	public void theAuthorizationsCanBeTurnedOff() throws Exception {
		String saved = System.getProperty(DnsServer.PROP_REPORT_AUTHORIZATIONS);
		System.setProperty(DnsServer.PROP_REPORT_AUTHORIZATIONS, "false");
		try {
			server.loadZones();
			assertEquals(NXDOMAIN, ask("mail.example._report._dmarc.primary.test", DNS.TXT).getResponseCode());
		} finally {
			restore(DnsServer.PROP_REPORT_AUTHORIZATIONS, saved);
		}
		server.loadZones();
		assertEquals("v=DMARC1", txt(ask("mail.example._report._dmarc.primary.test", DNS.TXT)));
	}

	@Test
	public void aDomainRemovedFromTheListIsNoLongerServed() throws Exception {
		settings("primary.test,child.test");
		assertTrue(server.shouldReloadZones());
		server.loadZones();
		assertNull(server.getZone("mail.example"));
		assertEquals(REFUSED, ask("mail.example", DNS.MX).getResponseCode());
		assertEquals(NXDOMAIN, ask("mail.example._report._dmarc.primary.test", DNS.TXT).getResponseCode());
		// a domain with a zone file is served from it, listed or not
		assertNotNull(server.getZone("child.test"));
	}

	@Test
	public void aChangeWritesTheZoneFile() throws Exception {
		A a = new A("special.mail.example");
		a.setAddress("10.2.0.1");
		a.setTTL(300);
		assertEquals(DNS.NOERROR, update("mail.example", a));
		FileSource file = dir.getChild("mail.example.txt");
		assertTrue(file.exists(), "the zone file is written");
		assertTrue(dir.getChild("mail.example.txt.jnl").exists(), "and the change journaled beside it");
		assertEquals("[special.mail.example A 10.2.0.1]", answers(ask("special.mail.example", DNS.A)).toString());
		assertEquals("[mail.example MX 10 mx1.mail.example.]", answers(ask("mail.example", DNS.MX)).toString());
		assertTrue(new String(TestFiles.bytes(file), java.nio.charset.StandardCharsets.UTF_8).contains("$INHERIT\n"));

		// read back from the file: the same zone, now with a file
		assertTrue(server.shouldReloadZones());
		server.loadZones();
		Zone z = server.getZone("mail.example");
		assertFalse(z.getOwn().isVirtual());
		assertEquals(Zone.SHARED, z.getOwn().getInheritFrom());
		assertEquals("[special.mail.example A 10.2.0.1]", answers(ask("special.mail.example", DNS.A)).toString());

		// with a file it stays served when it leaves the list (its own records added to the shared zone's)
		settings("primary.test,child.test");
		server.loadZones();
		assertEquals("[special.mail.example A 10.2.0.1]", answers(ask("special.mail.example", DNS.A)).toString());
	}

	@Test
	public void errorsAreReported() throws Exception {
		write(settings, "domains=good.example,not_a domain!\n");
		server.loadZones();
		String errors = String.join("\n", server.getZoneErrors());
		assertTrue(errors.contains("not a domain name"), errors);
		// the rest is served
		assertNotNull(server.getZone("good.example"));
	}

	@Test
	public void withoutASharedZoneTheListedDomainsArentServed() throws Exception {
		System.clearProperty(DnsServer.PROP_SHARED_ZONE);
		DnsServer none = new DnsServer();
		none.loadZones();
		assertNull(none.getZone("mail.example"));
		String errors = String.join("\n", none.getZoneErrors());
		assertTrue(errors.contains(DnsServer.PROP_SHARED_ZONE+" is not set"), errors);
		// the error names only the domain that needs the shared zone
		assertTrue(errors.contains("[mail.example]"), errors);
		// a zone with a file is still served, from its own records
		assertNotNull(none.getZone("child.test"));
	}

	@Test
	public void listedDomainsWithTheirOwnZonesNeedNoSharedZone() throws Exception {
		// a fresh install: the list holds only domains with zone files (the primary zone)
		write(settings, "domains=primary.test\n");
		System.clearProperty(DnsServer.PROP_SHARED_ZONE);
		DnsServer own = new DnsServer();
		own.loadZones();
		String errors = String.join("\n", own.getZoneErrors());
		assertFalse(errors.contains("aren't served"), errors);
		assertNotNull(own.getZone("primary.test"));
	}

	/** A list of a deployment's own, with a setting no description names */
	public static class OwnList implements us.bringardner.parley.net.server.IDomainList {
		private String domain;

		@Override
		public void initialize(java.util.function.Function<String, String> setting) {
			domain = setting.apply("mine");
		}

		@Override
		public boolean contains(String name) {
			return getDomains().contains(name);
		}

		@Override
		public java.util.Set<String> getDomains() {
			return domain == null ? java.util.Set.of() : java.util.Set.of(domain);
		}

		@Override
		public void reload() {
		}

		@Override
		public boolean reloadIfChanged() {
			return false;
		}
	}

	@Test
	public void aCustomListGetsItsSettingsFromTheServersFile() throws Exception {
		FileSource file = keys.getChild("dns.properties");
		write(file, DnsServer.PROP_DOMAIN_LIST+"="+OwnList.class.getName()+"\n"+DnsServer.PROP_DOMAIN_LIST+".mine=mine.example\n");
		DnsServer other = new DnsServer();
		java.util.Properties handed = new java.util.Properties();
		handed.setProperty(other.propertyName("configFile"), TestFiles.setting(file));
		other.setConfiguration(handed);
		try {
			other.loadSettings();
			us.bringardner.parley.core.BaseObject.clearSettings();
			other.loadZones();
			assertEquals("[mine.example]", other.getListedDomains().toString());
		} finally {
			us.bringardner.parley.core.BaseObject.clearSettings();
		}
	}

	@Test
	public void anotherSettingCanHoldTheList() throws Exception {
		write(settings, "domains=mail.example\nzones=other.example\n");
		String saved = System.getProperty(DnsServer.PROP_DOMAIN_LIST+".key");
		System.setProperty(DnsServer.PROP_DOMAIN_LIST+".key", "zones");
		try {
			DnsServer other = new DnsServer();
			other.loadZones();
			assertNotNull(other.getZone("other.example"));
			assertNull(other.getZone("mail.example"));
			assertEquals("[other.example]", other.getListedDomains().toString());
		} finally {
			restore(DnsServer.PROP_DOMAIN_LIST+".key", saved);
		}
	}
}
