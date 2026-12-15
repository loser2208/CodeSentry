package demo;

import java.security.MessageDigest;

public class TokenService {
    public String newToken() {
        java.util.Random r = new java.util.Random();
        return Long.toHexString(r.nextLong());
    }

    public byte[] fingerprint(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(data);
    }
}
