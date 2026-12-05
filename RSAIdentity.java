import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

public class RSAIdentity {
    private BigInteger d; //private key

    public BigInteger e; //public exponent
    public BigInteger n; //public modulus

    private SecureRandom keyGen; //Cryptographically strong RNG

    public RSAIdentity(){
        keyGen = new SecureRandom();

        e = new BigInteger("65537"); // default choice for RSA public exponent due to its security and clean operations

        //Numbers used in key generation
        BigInteger phiN;
        BigInteger p;
        BigInteger q;
        
        do {
            p = BigInteger.probablePrime(1024, keyGen);
            q = BigInteger.probablePrime(1024, keyGen);
            phiN = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        } while (p.equals(q) || !e.gcd(phiN).equals(BigInteger.ONE)); //ensures GCD(phiN,e) = 1 and that p !== q

        //Creates public modulus value
        n = p.multiply(q);
        //creates private exponent value
        d = e.modInverse(phiN);
    }

    /**
     * 
     * @return array containing the user's public RSA values in the order: [public exponent, public modulus]
     */
    public BigInteger[] getPublicValues(){
        BigInteger[] publicVals = {e,n};

        return publicVals;
    }

    /**
     * Signs a hash of the given value using the private exponent, and public modulus n.
     * 
     * hashedValue^d mod n
     * 
     * @param dhPublicValue is variable to be shared with the other party to create the shared secret key in DHE
     * @return BigInteger containing the RSA signature of the hashed version of the public value.
     */
    public BigInteger sign(BigInteger dhPublicValue){
        try{
            //Process to hash dhPublicValue
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = sha256.digest(dhPublicValue.toByteArray());
            BigInteger hashInt = new BigInteger(1,hashBytes);

            //performs hashInt^d mod n before returning
            return hashInt.modPow(d,n);
        } catch(NoSuchAlgorithmException ex) {
            throw new RuntimeException("SHA-256 not available", ex);        }
    } 

    /**
     * Compares the hash recovered from the given signature to the hash calculated from the given message.
     * We recover the hash from the given signature using the sender's public exponent e and modulus n.
     * 
     * signature^e mod n
     * 
     * @param signature - the shared signature from the other party derived from the hash of their DHE public value
     * @param dhPublicValue - the other party's public value, not hashed
     * @param senderE - the sender's public RSA exponent, e
     * @param senderN - the sender's public RSA modulus, N
     * @return
     */
    public static boolean verify(BigInteger signature, BigInteger dhPublicValue, BigInteger senderE, BigInteger senderN){
        try {
            //Decrypts the signature and recovers the supposed hash of dhPublicValue
            BigInteger recoveredHash = signature.modPow(senderE, senderN);

            //Process to hash dhPublicValue to compare to the recovered value
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = sha256.digest(dhPublicValue.toByteArray());
            BigInteger expectedHash = new BigInteger(1,hashBytes);

            //Returns T/F if the two hashes are the same, meaning the sender has been verified.
            return recoveredHash.equals(expectedHash);
        } catch (NoSuchAlgorithmException ex) {
            throw new RuntimeException("SHA-256 not available", ex);
        }
    }
}
