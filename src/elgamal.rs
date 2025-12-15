extern crate curve25519_dalek;
extern crate rand;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand::rngs::OsRng;
use sha2::{Digest, Sha512};

use crate::keys::KeyPair;

/// Struct to hold the ElGamal ciphertext
pub struct ElGamalCiphertext {
    pub c1: RistrettoPoint, // C1 = r * G
    pub c2: Scalar, // C2 = M + Hash(r * public_key) as a Scalar: we want to encrypt AES keys as scalars
}

impl ElGamalCiphertext {
    /// Generates a new KeyPair for encryption
    #[allow(dead_code)]
    pub fn keygen() -> KeyPair {
        KeyPair::generate()
    }

    /// Encrypts a message (represented as a scalar) using the recipient's public key
    /// Returns an `ElGamalCiphertext` struct containing the encrypted message
    pub fn encrypt(message: &Scalar, public_key: &RistrettoPoint) -> ElGamalCiphertext {
        let mut rng = OsRng;

        // Step 1: Generate random nonce r
        let r = Scalar::random(&mut rng);

        // Step 2: Compute c1 = g^r
        let c1 = r * RISTRETTO_BASEPOINT_POINT;

        // Step 3: Compute shared secret pk^r
        let shared_secret = r * public_key;

        // Step 4: Hash the shared secret H(pk^r)
        let mut hasher = Sha512::new();
        hasher.update(shared_secret.compress().as_bytes());
        let hash_result = hasher.finalize();
        let hash_scalar = Scalar::from_bytes_mod_order_wide(&hash_result.as_slice().try_into().unwrap());

        // Step 5: Compute c2 = H(pk^r) + m
        let c2 = hash_scalar + message;

        ElGamalCiphertext { c1, c2 }
    }

    /// Decrypts an ElGamal ciphertext using the recipient's private key
    /// Returns the decrypted scalar (original message)
    #[allow(dead_code)]
    pub fn decrypt(&self, private_key: &Scalar) -> Scalar {
        // Step 1: Compute shared secret c1^sk
        let shared_secret = private_key * self.c1;

        // Step 2: Hash the shared secret H(c1^sk)
        let mut hasher = Sha512::new();
        hasher.update(shared_secret.compress().as_bytes());
        let hash_result = hasher.finalize();
        let hash_scalar = Scalar::from_bytes_mod_order_wide(&hash_result.as_slice().try_into().unwrap());

        // Step 3: Recover message m = c2 - H(c1^sk)
        let message = self.c2 - hash_scalar;

        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::scalar::Scalar; // Ensure KeyPair is imported for testing

    #[test]
    fn test_elgamal_correctness() {
        // Generate key pair for encryption and decryption
        let keypair = ElGamalCiphertext::keygen();

        // Message to encrypt (as a scalar)
        let message = Scalar::random(&mut OsRng);

        // Encrypt the message
        let ciphertext = ElGamalCiphertext::encrypt(&message, &keypair.public_key);

        // Decrypt the message
        let decrypted_message = ciphertext.decrypt(&keypair.private_key);

        // Ensure the decrypted message matches the original message
        assert_eq!(
            decrypted_message, message,
            "Decrypted message should match the original message"
        );
    }

    #[test]
    fn test_elgamal_different_keys() {
        // Generate two different key pairs
        let keypair1 = ElGamalCiphertext::keygen();
        let keypair2 = ElGamalCiphertext::keygen();

        // Message to encrypt
        let message = Scalar::random(&mut OsRng);

        // Encrypt with the first keypair
        let ciphertext = ElGamalCiphertext::encrypt(&message, &keypair1.public_key);

        // Attempt to decrypt with the wrong keypair
        let decrypted_message_wrong_key = ciphertext.decrypt(&keypair2.private_key);

        // Ensure the decrypted message with the wrong key does not match the original message
        assert_ne!(
            decrypted_message_wrong_key, message,
            "Decryption with the wrong key should not match the original message"
        );
    }

    #[test]
    fn test_elgamal_repeated_encryption_produces_different_ciphertexts() {
        // Generate key pair
        let keypair = ElGamalCiphertext::keygen();

        // Message to encrypt
        let message = Scalar::random(&mut OsRng);

        // Encrypt the same message twice
        let ciphertext1 = ElGamalCiphertext::encrypt(&message, &keypair.public_key);
        let ciphertext2 = ElGamalCiphertext::encrypt(&message, &keypair.public_key);

        // Ensure that the two ciphertexts are different due to randomness in encryption
        assert_ne!(
            ciphertext1.c1, ciphertext2.c1,
            "Ciphertexts should have different C1 values due to random nonce"
        );
        assert_ne!(
            ciphertext1.c2, ciphertext2.c2,
            "Ciphertexts should have different C2 values due to different shared secrets"
        );
    }

    #[test]
    fn test_elgamal_encrypt_small_scalar() {
        // Generate key pair
        let keypair = ElGamalCiphertext::keygen();

        // Small message to encrypt (scalar of 1)
        let small_message = Scalar::ONE;

        // Encrypt the small scalar
        let ciphertext = ElGamalCiphertext::encrypt(&small_message, &keypair.public_key);

        // Decrypt the message
        let decrypted_message = ciphertext.decrypt(&keypair.private_key);

        // Ensure the decrypted message matches the original small message
        assert_eq!(
            decrypted_message, small_message,
            "Decrypted small scalar message should match the original small scalar"
        );
    }

    #[test]
    fn test_elgamal_encrypt_zero_scalar() {
        // Generate key pair
        let keypair = ElGamalCiphertext::keygen();

        // Message to encrypt (scalar of 0)
        let zero_message = Scalar::ZERO;

        // Encrypt the zero scalar
        let ciphertext = ElGamalCiphertext::encrypt(&zero_message, &keypair.public_key);

        // Decrypt the message
        let decrypted_message = ciphertext.decrypt(&keypair.private_key);

        // Ensure the decrypted message matches the original zero scalar
        assert_eq!(
            decrypted_message, zero_message,
            "Decrypted zero scalar message should match the original zero scalar"
        );
    }
}
