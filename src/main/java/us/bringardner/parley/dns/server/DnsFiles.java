package us.bringardner.parley.dns.server;

import java.io.IOException;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;

/**
 * The file a setting names (To-Do 18.15): a path on this machine or a {@code filesource:} URL (a file system of its
 * own); some settings take a relative path as relative to a folder ({@link DnsServer#PROP_DNS_DIR}).
 *
 * @since 2.0.0
 */
public final class DnsFiles {

	private DnsFiles() {
	}

	/**
	 * Whether a path is absolute, as File.isAbsolute() says on this system: it
	 * starts with {@code /} (and, on Windows, with {@code \} or a drive letter). Every file system
	 * takes {@code /} paths; a {@code filesource:} URL is not a path (see {@link FileSourceFactory#isUrl}).
	 */
	public static boolean isAbsolutePath(String path) {
		String p = path == null ? "" : path.trim();
		if( p.startsWith("/") ) {
			return true;
		}
		if( FileSourceFactory.isWindows() ) {
			return p.startsWith("\\") || (p.length() >= 3 && Character.isLetter(p.charAt(0)) && p.charAt(1) == ':'
					&& (p.charAt(2) == '\\' || p.charAt(2) == '/'));
		}
		return false;
	}

	/**
	 * The file a setting names, with a relative path under a folder: a {@code filesource:} URL
	 * (its own file system) or an absolute path on FACTORY ({@link FileSourceFactory#resolve}), or
	 * a relative path under DIR.
	 *
	 * @param factory the file system of a path
	 * @param dir the folder of a relative path
	 * @param value the setting's value
	 * @return the file (which may not exist)
	 * @throws IOException if the file system can't be reached
	 */
	public static FileSource resolve(FileSourceFactory factory, FileSource dir, String value) throws IOException {
		String v = value.trim();
		if( FileSourceFactory.isUrl(v) || isAbsolutePath(v) ) {
			return factory.resolve(v);
		}
		return dir.getChild(v);
	}

	/** The file next to F named its name plus SUFFIX (as the File of the path plus the suffix). */
	static FileSource sibling(FileSource f, String suffix) throws IOException {
		FileSource parent = f.getParentFile();
		return parent == null ? f.getFileSourceFactory().createFileSource(f.getPath()+suffix) : parent.getChild(f.getName()+suffix);
	}

	/**
	 * When the file was changed (ms), or 0 if it doesn't exist or can't be asked, as
	 * File.lastModified(): for stamps that only have to change when the file does.
	 */
	static long lastModified(FileSource f) {
		try {
			return f.exists() ? f.contentLastModified() : 0;
		} catch(IOException e) {
			return 0;
		}
	}
}
