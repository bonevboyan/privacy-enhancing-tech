use crate::schnorr::SchnorrSignature;
use crate::serializers::*;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Serialize};
use serde_json;
use std::fs::File;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub version: u8, // The version number of the message (1 byte)

    #[serde(
        serialize_with = "serialize_base64",
        deserialize_with = "deserialize_base64"
    )]
    pub payload: Vec<u8>, // The message content (or payload) stored as a Base64-encoded string in JSON.
    #[serde(
        serialize_with = "serialize_fixed_base64",
        deserialize_with = "deserialize_fixed_base64"
    )]
    pub recipient: [u8; 32], // The recipient's identifier (stored as Vec<u8> to serialize easily)
    #[serde(
        serialize_with = "serialize_fixed_base64",
        deserialize_with = "deserialize_fixed_base64"
    )]
    pub sender: [u8; 32], // The recipient's identifier (stored as Vec<u8> to serialize easily)
    #[serde(
        serialize_with = "serialize_schnorr_signature",
        deserialize_with = "deserialize_schnorr_signature"
    )]
    pub signature: SchnorrSignature,
}

impl Message {
    /// Creates a new message with a version, payload, and recipient (CompressedRistretto converted to Vec<u8>)
    pub fn new(
        version: u8,
        payload: Vec<u8>,
        sender: CompressedRistretto,
        recipient: CompressedRistretto,
        signature: SchnorrSignature,
    ) -> Self {
        Message {
            version,
            payload,
            sender: sender.to_bytes(),
            recipient: recipient.to_bytes(),
            signature,
        }
    }

    /// Writes the message to a JSON file
    pub fn to_file(&self, filepath: &str) -> std::io::Result<()> {
        let file = File::create(filepath)?;
        serde_json::to_writer_pretty(file, &self)?; // Write JSON in a human-readable format
        Ok(())
    }

    /// Encrypts the whole message using hybrid encryption
    pub fn encrypt(&mut self, elgamal_public_key: &RistrettoPoint) -> Result<(), String> {
        use crate::hybrid_enc::HybridCiphertext;
        use crate::serializers::serialize_message_to_bytes;

        // Step 1: Serialize the entire message to bytes
        let message_bytes = serialize_message_to_bytes(self)?;

        // Step 2: Encrypt the serialized message using hybrid encryption
        let hybrid_ciphertext = HybridCiphertext::encrypt(&message_bytes, elgamal_public_key)?;

        // Step 3: Serialize the hybrid ciphertext to bytes
        let ciphertext_bytes = hybrid_ciphertext.serialize();

        // Step 4: Update the message fields
        self.payload = ciphertext_bytes;
        self.version += 1;
        self.sender = [0u8; 32]; // default sender
        self.recipient = elgamal_public_key.compress().to_bytes();
        self.signature = SchnorrSignature::emty_signature();

        Ok(())
    }

    /// Decrypts the payload using hybrid decryption, sets version back to 0
    #[allow(dead_code)]
    pub fn decrypt(&mut self, elgamal_private_key: &Scalar) -> Result<(), String> {
        use crate::hybrid_enc::HybridCiphertext;
        use crate::serializers::deserialize_message_from_bytes;

        // Step 1: Deserialize the hybrid ciphertext from the payload
        let hybrid_ciphertext = HybridCiphertext::deserialize(&self.payload)?;

        // Step 2: Decrypt the hybrid ciphertext
        let plaintext_bytes = hybrid_ciphertext.decrypt(elgamal_private_key)?;

        // Step 3: Deserialize the plaintext back into a Message
        let decrypted_message = deserialize_message_from_bytes(&plaintext_bytes)?;

        // Step 4: Update the current message with the decrypted values
        self.version = decrypted_message.version;
        self.payload = decrypted_message.payload;
        self.sender = decrypted_message.sender;
        self.recipient = decrypted_message.recipient;
        self.signature = decrypted_message.signature;

        Ok(())
    }

    /// signs the payload using Schnorr signatures, sets the signing public key as sender
    pub fn sign(&mut self, signing_key: &Scalar) {
        use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;

        // Step 1: Derive public key from signing key
        let public_key = signing_key * RISTRETTO_BASEPOINT_POINT;

        // Step 2: Sign the payload
        let signature = SchnorrSignature::sign(&self.payload, signing_key);

        // Step 3: Update message fields
        self.signature = signature;
        self.sender = public_key.compress().to_bytes();
    }

    #[allow(dead_code)]
    pub fn verify(&self) -> bool {
        use curve25519_dalek::ristretto::CompressedRistretto;

        // Step 1: Extract sender public key
        let sender_compressed = CompressedRistretto(self.sender);
        let sender_public_key = match sender_compressed.decompress() {
            Some(pk) => pk,
            None => return false,
        };

        // Step 2: Verify the signature
        SchnorrSignature::verify(&self.signature, &self.payload, &sender_public_key)
    }

    /// Display the message for debugging
    #[allow(dead_code)]
    pub fn display(&self) {
        println!("Message version: {}", self.version);
        println!("Payload length: {} bytes", self.payload.len());
        println!("Sender: {:?}", self.sender);
        println!("Recipient: {:?}", self.recipient);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;
    use curve25519_dalek::ristretto::RistrettoPoint;
    use rand::rngs::OsRng;

    #[test]
    fn test_message_creation() {
        // Create a sample payload and recipient
        let payload = b"Hello, this is a message!".to_vec();
        let mut csprng = OsRng;
        let recipient = RistrettoPoint::random(&mut csprng).compress();

        // Create a new message
        let version: u8 = 1;
        let message = Message::new(
            version,
            payload.clone(),
            recipient,
            recipient,
            SchnorrSignature::emty_signature(),
        );

        // Check if the fields match
        assert_eq!(message.version, version);
        assert_eq!(message.payload, payload);
        assert_eq!(message.recipient, recipient.to_bytes());

        // Display the message
        message.display();
    }

    #[test]
    fn test_message_encryption_and_decryption() {
        // Sample message to encrypt
        let payload = b"Hello, hybrid encryption!".to_vec();

        // Generate ElGamal keypair
        let keypair = KeyPair::generate();

        // Create a new message with version 0
        let mut message = Message::new(
            0,
            payload.clone(),
            keypair.public_key.compress(),
            keypair.public_key.compress(),
            SchnorrSignature::emty_signature(),
        );

        // Encrypt the message
        message
            .encrypt(&keypair.public_key)
            .expect("Encryption failed");

        // Ensure the message version is 1 after encryption
        assert_eq!(message.version, 1, "Version should be 1 after encryption");

        // Ensure the payload is not the same as the original (it should be encrypted)
        assert_ne!(
            message.payload, payload,
            "Encrypted payload should not match the original payload"
        );

        // Decrypt the message
        message
            .decrypt(&keypair.private_key)
            .expect("Decryption failed");

        // Ensure the message version is back to 0 after decryption
        assert_eq!(message.version, 0, "Version should be 0 after decryption");

        // Ensure the decrypted message matches the original payload
        assert_eq!(
            message.payload, payload,
            "Decrypted payload should match the original payload"
        );
    }
}
