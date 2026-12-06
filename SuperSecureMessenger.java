import java.math.BigInteger;
import javax.swing.SwingUtilities;
import java.nio.charset.StandardCharsets;

public class SuperSecureMessenger {

    //Symmetric key
    private static byte[] sessionKey = null;

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            UI ui = new UI();
            UIActions actions = new UIActions(ui);

            RSAIdentity aliceRSA = new RSAIdentity();
            RSAIdentity bobRSA = new RSAIdentity();

            actions.displayInPublicInfo("DH Generator (G): " + DHEIdentity.G);
            actions.displayInPublicInfo("DH Prime Modulus (P): " + shorten(DHEIdentity.P) + "\n");
            actions.displayInPublicInfo("Alice RSA Public Key (e,n): " + aliceRSA.e + ", " + shorten(aliceRSA.n) + "\n");
            actions.displayInPublicInfo("Bob RSA Public Key (e,n): " + bobRSA.e + ", " + shorten(bobRSA.n) + "\n");

            ui.clearButton.addActionListener(e -> {
                actions.clearAll();
                sessionKey = null;
                
                actions.displayInPublicInfo("DH Generator (G): " + DHEIdentity.G);
                actions.displayInPublicInfo("DH Prime Modulus (P): " + shorten(DHEIdentity.P) + "\n");
                actions.displayInPublicInfo("Alice RSA Public Key (e,n): " + aliceRSA.e + ", " + shorten(aliceRSA.n) + "\n");
                actions.displayInPublicInfo("Bob RSA Public Key (e,n): " + bobRSA.e + ", " + shorten(bobRSA.n) + "\n");
            });
            ui.handshakeButton.addActionListener(e -> tlsHandshake(actions, aliceRSA, bobRSA));
            aliceSend(ui, actions);
            bobSend(ui,actions);

            ui.setVisible(true);
        });
    }

    /** Makes Alice's Send button deliver her typed message to Bob's receiver box. */
    private static void aliceSend(UI ui, UIActions actions) {
        ui.aliceSend.addActionListener(e -> {
            String message = actions.takeAliceMessage();
            actions.displayInAlice(message);
            if (!message.isBlank()) {
                if (sessionKey == null) {
                    actions.displayInMal("Alice -> Bob: " + message);
                    actions.displayInBob("Alice: " + message);
                } else {

                    // AES encryption performed here
                    byte[] wire = seal("Alice", "Bob", message);
                    actions.displayInMal("Alice -> Bob: " + hex(wire));

                    try { actions.displayInBob("Alice: " + open("Alice", "Bob", wire));
                    } catch (SecurityException ex) { actions.displayInBob("ERROR: authentication failed"); }
                }
            }
        });
    }

    /** Makes Alice's Send button deliver her typed message to Bob's receiver box. */
    private static void bobSend(UI ui, UIActions actions) {
        ui.bobSend.addActionListener(e -> {
            String message = actions.takeBobMessage();
            if (!message.isBlank()) {
                actions.displayInBob(message);
                if (sessionKey == null) {
                    actions.displayInMal("Bob -> Alice: " + message);
                    actions.displayInAlice("Bob: " + message);
                } else {
                    // Encrypt message for transport
                    byte[] wire = seal("Bob", "Alice", message);
                    actions.displayInMal("Bob -> Alice: " + hex(wire));
                    try {
                        actions.displayInAlice("Bob: " + open("Bob", "Alice", wire));
                    } catch (SecurityException ex) { actions.displayInAlice("ERROR: authentication failed"); }
                }
            }
        });
    }

    private static String shorten(BigInteger val) {
        String hex = val.toString(16).toUpperCase();
        return hex.substring(0, 8) + "..." + hex.substring(hex.length() - 8);
    }

    private static void tlsHandshake(UIActions actions, RSAIdentity aliceRSA, RSAIdentity bobRSA) {
        // --- TCP 3-Way Handshake ---
        actions.displayInAlice("TCP 3-Way Handshake:");
        actions.displayInBob("TCP 3-Way Handshake:");
        actions.displayInMal("TCP 3-Way Handshake");

        actions.displayInAlice("TCP [SYN]");
        actions.displayInBob("Alice: TCP [SYN]");
        actions.displayInMal("Alice -> Bob: TCP [SYN]");

        actions.displayInBob("TCP [SYN ACK]");
        actions.displayInAlice("Bob: TCP [SYN ACK]");
        actions.displayInMal("Bob -> Alice: TCP [SYN ACK]");

        actions.displayInAlice("TCP [ACK]");
        actions.displayInBob("Alice: TCP [ACK]");
        actions.displayInMal("Alice -> Bob: TCP [ACK]");

        // --- TLS Handshake ---
        actions.displayInAlice("TLS Handshake:");
        actions.displayInBob("TLS Handshake:");
        actions.displayInMal("TLS Handshake");

        // 1. Client Hello
        //TODO: Add which symmetric cipher will be used for the cipher suite.
        actions.displayInAlice("Client Hello (Cipher Suite: TLS_DHE_RSA_...)");
        actions.displayInBob("Alice: Client Hello (Cipher Suite: TLS_DHE_RSA_...)");
        actions.displayInMal("Alice -> Bob: Client Hello");

        // 2. Server Hello
        actions.displayInBob("Server Hello (Cipher suite accepted)");
        actions.displayInAlice("Bob: Server Hello (Cipher suite accepted)");
        actions.displayInMal("Bob -> Alice: Server Hello");

        // 3. Certificate (Bob sends his RSA public key)
        String bobCert = "e=" + bobRSA.e + ", n=" + shorten(bobRSA.n);
        actions.displayInBob("Certificate (" + bobCert + ")");
        actions.displayInAlice("Bob: Certificate (" + bobCert + ")");
        actions.displayInMal("Bob -> Alice: Certificate (" + bobCert + ")");

        // 4. Server Key Exchange (Bob generates ephemeral B, signs it, and sends both)
        DHEIdentity bobDH = new DHEIdentity();
        BigInteger B = bobDH.getPublicValue();
        BigInteger sigB = bobRSA.sign(B);

        actions.displayInBob("Server Key Exchange (B=" + shorten(B) + ", sigB=" + shorten(sigB) + ")");
        actions.displayInAlice("Bob: Server Key Exchange (B=" + shorten(B) + ", sigB=" + shorten(sigB) + ")");
        actions.displayInMal("Bob -> Alice: Server Key Exchange (B=" + shorten(B) + ", sigB=" + shorten(sigB) + ")");
        actions.displayInPublicInfo("Bob's Ephemeral DH Public Value: " + shorten(B));
        actions.displayInPublicInfo("Bob's public Diffie Hellman Key Signature: " + shorten(sigB) + "\n");

        // Alice verifies Bob's signature BEFORE computing the shared secret
        if (!RSAIdentity.verify(sigB, B, bobRSA.e, bobRSA.n)) {
            actions.displayInAlice("ERROR: Bob's signature failed verification!");
            return;
        }
        actions.displayInAlice("Verified Bob's RSA signature.");

        // 5. Client Key Exchange (Alice sends her RSA public key, ephemeral A, and sigA)
        DHEIdentity aliceDH = new DHEIdentity();
        BigInteger A = aliceDH.getPublicValue();
        BigInteger sigA = aliceRSA.sign(A);

        actions.displayInAlice("Client Key Exchange (A=" + shorten(A) + ", sigA=" + shorten(sigA) + ")");
        actions.displayInBob("Alice: Client Key Exchange (A=" + shorten(A) + ", sigA=" + shorten(sigA) + ")");
        actions.displayInMal("Alice -> Bob: Client Key Exchange (A=" + shorten(A) + ", sigA=" + shorten(sigA) + ")");
        actions.displayInPublicInfo("Alice's Ephemeral DH Public Value: " + shorten(A));
        actions.displayInPublicInfo("Alice's public Diffie Hellman Key Signature: " + shorten(sigA) + "\n");

        // Bob verifies Alice's signature BEFORE computing the shared secret
        if (!RSAIdentity.verify(sigA, A, aliceRSA.e, aliceRSA.n)) {
            actions.displayInBob("ERROR: Alice's signature failed verification!");
            return;
        }
        actions.displayInBob("Verified Alice's RSA signature.");

        // 6. Both derive the 256-bit shared key locally
        byte[] aliceKey = aliceDH.computeSharedSecretKey(B);
        byte[] bobKey = bobDH.computeSharedSecretKey(A);

        if (java.util.Arrays.equals(aliceKey,bobKey)) {
            sessionKey = aliceKey;
            actions.displayInAlice("Handshake Complete! 256-bit session key derived.");
            actions.displayInBob("Handshake Complete! 256-bit session key derived.");

            actions.displayInAlice("DERIVED SESSION KEY: " + shorten(new BigInteger(1, sessionKey)));
            actions.displayInBob("DERIVED SESSION KEY: " + shorten(new BigInteger(1, sessionKey)));
        }
    }

    private static byte[] seal(String from, String to, String msg) {
        byte[] aad = (from + "->" + to).getBytes(StandardCharsets.UTF_8);
        return AESGCM.encrypt(sessionKey, msg.getBytes(StandardCharsets.UTF_8), aad);
    }

    private static String open(String from, String to, byte[] wire) {
        byte[] aad = (from + "->" + to).getBytes(StandardCharsets.UTF_8);
        return new String(AESGCM.decrypt(sessionKey, wire, aad), StandardCharsets.UTF_8);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
