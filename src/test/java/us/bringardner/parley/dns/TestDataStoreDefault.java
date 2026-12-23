package us.bringardner.parley.dns;

import java.io.IOException;

import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

import us.bringardner.parley.files.FileSource;

/**
 * A DNS server can't start without a data store, so every test class has one, unless it names its own: a folder under
 * target. Registered in META-INF/services, so it applies in Maven and in an IDE alike.
 */
public class TestDataStoreDefault implements BeforeAllCallback {

	@Override
	public void beforeAll(ExtensionContext context) throws IOException {
		FileSource folder = Fixtures.projectDir().getChild("target").getChild("test-data-store");
		if( !folder.isDirectory() && !folder.mkdirs() && !folder.isDirectory()) {
			throw new IOException("Can't make "+folder);
		}
		System.setProperty("parley.dns.dataStore", folder.getAbsolutePath());
	}
}
