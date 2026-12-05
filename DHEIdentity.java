
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

public class DHEIdentity {
    //RFC 3526 group 14 prime. Chosen for it's proven security
    private static final String RFC3526_2048_HEX = 
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF";

    private static final BigInteger P = new BigInteger(RFC3526_2048_HEX, 16);
    //Value chosen based on RFC 3526 group 14
    public static final BigInteger G = BigInteger.TWO;

    //Shared public value to calculate the shared secret. Often denoted A or B in DHE.
    public BigInteger sharedPublicValue;

    //Private exponent chosen that is 1 < X < p-1
    private BigInteger privExponent;
    
    //Cryptographically secure RNG
    static SecureRandom keyGen = new SecureRandom();

    public DHEIdentity(){
        //Private exponent calculation
        privExponent = new BigInteger(P.bitLength() - 1, keyGen);
        
        //Public value calculation, g^privExponent mod p
        sharedPublicValue = G.modPow(privExponent, P);
    }

    /**
     * 
     * @return public value for DHE
     */
    public BigInteger getPublicValue(){
        return sharedPublicValue;
    }

    /**
     * Computes the shared secret of DHE by using the chosen public values p and g, the private exponent a, the other party's public value B, 
     * and taking B^a mod p. this results in the shared key K by:
     * 
     * B^a mod p = (g^b)^a mod p = g^ba mod p = K = g^ab mod p = (g^a)^b mod p = A^b mod p
     * 
     * @param otherPublicValue public value of the other party
     * @return byte array of size 32, or, 256 bits. Standard size for symmetric encryption, so it may be used for any chosen encryption algorithm.
     */
    public byte[] computeSharedSecretKey(BigInteger otherPublicValue){
        BigInteger sharedSecret = otherPublicValue.modPow(privExponent, P);

        try{
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            return sha256.digest(sharedSecret.toByteArray());
        } catch(NoSuchAlgorithmException ex){
            throw new RuntimeException("SHA-256 not available", ex);
        }
    }


}
