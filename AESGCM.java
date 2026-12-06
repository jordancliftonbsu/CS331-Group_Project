import java.security.SecureRandom;

public final class AESGCM {
    private static final int NONCE_LEN = 12;
    private static final int TAG_LEN = 16;
    private static final SecureRandom RNG = new SecureRandom();

    private AESGCM() {}

    // ---AES core---

    private static final int[] SBOX = new int[256];

    static {
        // Generate the S-box: x -> affine(x^-1) over GF(2^8), m(x) = x^8 + x^4 + x^3 + x + 1.
        int p = 1, q = 1;
        do {
            p = (p ^ (p << 1) ^ ((p & 0x80) != 0 ? 0x11B : 0)) & 0xFF;   // p *= 3
            q ^= q << 1; q &= 0xFF;                                      // q /= 3
            q ^= q << 2; q &= 0xFF;
            q ^= q << 4; q &= 0xFF;
            if ((q & 0x80) != 0) q ^= 0x09;
            int x = q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4);
            SBOX[p] = (x ^ 0x63) & 0xFF;
        } while (p != 1);
        SBOX[0] = 0x63;
    }

    private static int rotl8(int x, int s) {
        return ((x << s) | (x >>> (8 - s))) & 0xFF;
    }

    // Multiplication by x in GF(2^8)
    private static int xtime(int a) {
        return ((a << 1) ^ ((a & 0x80) != 0 ? 0x1B : 0)) & 0xFF;
    }

    private static int subWord(int w) {
        return (SBOX[(w >>> 24) & 0xFF] << 24) | (SBOX[(w >>> 16) & 0xFF] << 16)
                | (SBOX[(w >>> 8) & 0xFF] << 8) | SBOX[w & 0xFF];
    }

    // Key schedule: 4*(Nr+1) 32-bit words
    private static int[] expandKey(byte[] key) {
        if (key.length != 32)
            throw new IllegalArgumentException("key must be 16, 24 or 32 bytes");
        int nk = key.length / 4, nr = nk + 6;
        int[] w = new int[4 * (nr + 1)];
        for (int i = 0; i < nk; i++)
            w[i] = ((key[4 * i] & 0xFF) << 24) | ((key[4 * i + 1] & 0xFF) << 16)
                    | ((key[4 * i + 2] & 0xFF) << 8) | (key[4 * i + 3] & 0xFF);

        int rcon = 1;
        for (int i = nk; i < w.length; i++) {
            int t = w[i - 1];
            if (i % nk == 0) {
                t = subWord((t << 8) | (t >>> 24)) ^ (rcon << 24);   // RotWord, SubWord, Rcon
                rcon = xtime(rcon);
            } else if (nk > 6 && i % nk == 4) {
                t = subWord(t);
            }
            w[i] = w[i - nk] ^ t;
        }
        return w;
    }

    // Encrypts one 16-byte block. State is column-major: s[r + 4c]
    private static byte[] encryptBlock(int[] w, byte[] in) {
        int nr = w.length / 4 - 1;
        int[] s = new int[16];
        for (int i = 0; i < 16; i++) s[i] = in[i] & 0xFF;

        addRoundKey(s, w, 0);
        for (int round = 1; round < nr; round++) {
            subBytes(s);
            shiftRows(s);
            mixColumns(s);
            addRoundKey(s, w, round);
        }
        subBytes(s);
        shiftRows(s);
        addRoundKey(s, w, nr);

        byte[] out = new byte[16];
        for (int i = 0; i < 16; i++) out[i] = (byte) s[i];
        return out;
    }

    private static void addRoundKey(int[] s, int[] w, int round) {
        for (int c = 0; c < 4; c++) {
            int k = w[4 * round + c];
            s[4 * c]     ^= (k >>> 24) & 0xFF;
            s[4 * c + 1] ^= (k >>> 16) & 0xFF;
            s[4 * c + 2] ^= (k >>> 8) & 0xFF;
            s[4 * c + 3] ^= k & 0xFF;
        }
    }

    private static void subBytes(int[] s) {
        for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    }

    // Row r rotates left by r positions
    private static void shiftRows(int[] s) {
        int[] t = s.clone();
        for (int r = 1; r < 4; r++)
            for (int c = 0; c < 4; c++)
                s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
    }

    // Each column is multiplied by the circulant matrix (2 3 1 1) over GF(2^8)
    private static void mixColumns(int[] s) {
        for (int c = 0; c < 4; c++) {
            int a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
            s[4 * c]     = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
            s[4 * c + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
            s[4 * c + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
            s[4 * c + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
        }
    }

    // ---GCM parts---

    private static long toLong(byte[] b, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[off + i] & 0xFF);
        return v;
    }

    private static void toBytes(long v, byte[] b, int off) {
        for (int i = 7; i >= 0; i--) { b[off + i] = (byte) v; v >>>= 8; }
    }

    // Multiplication in GF(2^128), reduction polynomial x^128 + x^7 + x^2 + x + 1 (GCM bit order)
    private static long[] gmul(long xh, long xl, long hh, long hl) {
        long zh = 0, zl = 0, vh = hh, vl = hl;
        for (int i = 0; i < 128; i++) {
            long bit = (i < 64) ? (xh >>> (63 - i)) & 1 : (xl >>> (127 - i)) & 1;

            if (bit == 1) {
                zh ^= vh; zl ^= vl;
            }
            boolean lsb = (vl & 1) == 1;
            vl = (vl >>> 1) | (vh << 63);
            vh >>>= 1;
            if (lsb) vh ^= 0xE100000000000000L;
        }
        return new long[] { zh, zl };
    }

    // GHASH_H(A, C) over zero-padded A and C, followed by the 64-bit length block.
    private static byte[] ghash(byte[] h, byte[] aad, byte[] ct, int ctOff, int ctLen) {
        long hh = toLong(h, 0), hl = toLong(h, 8);
        long yh = 0, yl = 0;

        byte[] blk = new byte[16];
        for (int pass = 0; pass < 2; pass++) {
            byte[] data = (pass == 0) ? aad : ct;
            int off = (pass == 0) ? 0 : ctOff;
            int len = (pass == 0) ? aad.length : ctLen;

            for (int i = 0; i < len; i += 16) {
                for (int z = 0; z < 16; z++) blk[z] = 0;
                System.arraycopy(data, off + i, blk, 0, Math.min(16, len - i));
                long[] y = gmul(yh ^ toLong(blk, 0), yl ^ toLong(blk, 8), hh, hl);
                yh = y[0]; yl = y[1];
            }
        }

        long[] y = gmul(yh ^ ((long) aad.length * 8), yl ^ ((long) ctLen * 8), hh, hl);
        byte[] out = new byte[16];
        toBytes(y[0], out, 0);
        toBytes(y[1], out, 8);
        return out;
    }

    // CTR keystream starting at counter value 2 (J0 + 1). Counter is the last 32 bits, big-endian
    private static byte[] ctr(int[] w, byte[] nonce, byte[] in, int inOff, int len) {
        byte[] out = new byte[len];
        byte[] cb = new byte[16];
        System.arraycopy(nonce, 0, cb, 0, NONCE_LEN);
        int counter = 2;
        for (int i = 0; i < len; i += 16) {
            cb[12] = (byte) (counter >>> 24); cb[13] = (byte) (counter >>> 16);
            cb[14] = (byte) (counter >>> 8);  cb[15] = (byte) counter;
            counter++;
            byte[] ks = encryptBlock(w, cb);
            int n = Math.min(16, len - i);
            for (int j = 0; j < n; j++) out[i + j] = (byte) (in[inOff + i + j] ^ ks[j]);
        }
        return out;
    }

    // Tag = E_K(J0) xor GHASH, with J0 = nonce || 0x00000001
    private static byte[] tag(int[] w, byte[] h, byte[] nonce, byte[] aad, byte[] ct, int ctOff, int ctLen) {
        byte[] j0 = new byte[16];
        System.arraycopy(nonce, 0, j0, 0, NONCE_LEN);
        j0[15] = 1;
        byte[] ek = encryptBlock(w, j0);
        byte[] g = ghash(h, aad, ct, ctOff, ctLen);
        for (int i = 0; i < 16; i++) g[i] ^= ek[i];
        return g;
    }

    // ---Main Methods---

    // Encrypts with a fresh random nonce
    public static byte[] encrypt(byte[] key, byte[] plaintext, byte[] aad) {
        byte[] nonce = new byte[NONCE_LEN];
        RNG.nextBytes(nonce);

        int[] w = expandKey(key);
        byte[] h = encryptBlock(w, new byte[16]);                 // H = E_K(0^128)

        byte[] ct = ctr(w, nonce, plaintext, 0, plaintext.length);
        byte[] t = tag(w, h, nonce, aad, ct, 0, ct.length);

        byte[] out = new byte[NONCE_LEN + ct.length + TAG_LEN];
        System.arraycopy(nonce, 0, out, 0, NONCE_LEN);
        System.arraycopy(ct, 0, out, NONCE_LEN, ct.length);
        System.arraycopy(t, 0, out, NONCE_LEN + ct.length, TAG_LEN);

        return out;
    }

    // Verifies the tag first, then decrypts. Throws SecurityException on any modification
    public static byte[] decrypt(byte[] key, byte[] message, byte[] aad) {
        if (message.length < NONCE_LEN + TAG_LEN) throw new SecurityException("message too short");
        int[] w = expandKey(key);
        byte[] h = encryptBlock(w, new byte[16]);

        byte[] nonce = new byte[NONCE_LEN];
        System.arraycopy(message, 0, nonce, 0, NONCE_LEN);
        int ctLen = message.length - NONCE_LEN - TAG_LEN;

        byte[] expected = tag(w, h, nonce, aad, message, NONCE_LEN, ctLen);
        int diff = 0;                                            // constant-time comparison
        for (int i = 0; i < TAG_LEN; i++) diff |= expected[i] ^ message[NONCE_LEN + ctLen + i];
        if (diff != 0) throw new SecurityException("authentication tag mismatch");

        return ctr(w, nonce, message, NONCE_LEN, ctLen);
    }
}