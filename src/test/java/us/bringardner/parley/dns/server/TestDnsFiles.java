package us.bringardner.parley.dns.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.dns.TestFiles;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.files.memory.MemoryFileSourceFactory;

/**
 * To-Do 18.15: the files the server's settings name.
 */
public class TestDnsFiles {

	@TempDir
	Path tmp;

	@Test
	public void aRelativePathIsUnderTheFolder() throws Exception {
		FileSource dir = TestFiles.local(tmp);
		FileSourceFactory local = dir.getFileSourceFactory();
		assertEquals(dir.getChild("keys/tsig.txt"), DnsFiles.resolve(local, dir, " keys/tsig.txt "));
		FileSource abs = DnsFiles.resolve(local, dir, dir.getChild("x").getAbsolutePath());
		assertEquals(dir.getChild("x").getAbsolutePath(), abs.getAbsolutePath());
		assertTrue(DnsFiles.isAbsolutePath("/etc/parley"));
		assertFalse(DnsFiles.isAbsolutePath("zones"));
		assertFalse(DnsFiles.isAbsolutePath("filesource:/zones?sourcetype=memory"), "a URL isn't a path");
	}

	@Test
	public void aUrlIsItsOwnFileSystem() throws Exception {
		FileSource memory = TestFiles.folder(TestFiles.MEMORY, tmp);
		TestFiles.write(memory.getChild("tsig.txt"), "k hmac-sha256 c2VjcmV0\n");
		FileSource dir = TestFiles.local(tmp);
		FileSource f = DnsFiles.resolve(dir.getFileSourceFactory(), dir, TestFiles.setting(memory.getChild("tsig.txt")));
		assertTrue(f.getFileSourceFactory() instanceof MemoryFileSourceFactory);
		assertTrue(f.exists());
		assertEquals("k hmac-sha256 c2VjcmV0\n", TestFiles.read(f));
	}
}
