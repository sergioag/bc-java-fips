package org.bouncycastle.mail.smime;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;

/**
 * Creates the backing temp files used for S/MIME streaming content.
 * <p>
 * This goes through {@link Files#createTempFile} so the file is created with owner-only
 * permissions (0600 on POSIX, owner-only ACL on Windows). {@link File#createTempFile} honours
 * the umask and so typically leaves the file world-readable, which matters here because the
 * temp files hold decrypted / decompressed / signed plaintext.
 */
class TempFileFactory
{
    static File createTempFile(String prefix, String suffix)
        throws IOException
    {
        return Files.createTempFile(prefix, suffix).toFile();
    }
}
