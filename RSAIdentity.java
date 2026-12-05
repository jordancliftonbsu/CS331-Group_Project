import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

public class RSAIdentity {
    private BigInteger d; //private key

    public BigInteger e; //public exponent
    public BigInteger n; //public modulus

    private SecureRandom keyGen;

    public RSAIdentity(){
        keyGen = new SecureRandom();

        e = new BigInteger("65537");

        BigInteger phiN;
        BigInteger p;
        BigInteger q;
        
        do {
            p = BigInteger.probablePrime(512, keyGen);
            q = BigInteger.probablePrime(512, keyGen);
            phiN = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        } while (p.equals(q) || !e.gcd(phiN).equals(BigInteger.ONE));

        n = p.multiply(q);
        d = e.modInverse(phiN);
    }

    public BigInteger[] getPublicValues(){
        BigInteger[] publicVals = {e,n};

        return publicVals;
    }

    public BigInteger sign(BigInteger dhPublicValue){
        try{
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = sha256.digest(dhPublicValue.toByteArray());
            BigInteger hashInt = new BigInteger(1,hashBytes);
            return hashInt.modPow(d,n);
        } catch(NoSuchAlgorithmException ex) {
            throw new RuntimeException("SHA-256 not available", ex);        }
    } 

    public static boolean verify(BigInteger signature, BigInteger dhPublicValue, BigInteger senderE, BigInteger senderN){
        try {
            BigInteger recoveredHash = signature.modPow(senderE, senderN);

            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = sha256.digest(dhPublicValue.toByteArray());
            BigInteger expectedHash = new BigInteger(1,hashBytes);

            return recoveredHash.equals(expectedHash);
        } catch (NoSuchAlgorithmException ex) {
            throw new RuntimeException("SHA-256 not available", ex);
        }
    }
}
