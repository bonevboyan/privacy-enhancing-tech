mod aes;
mod elgamal;
mod hybrid_enc;
mod keys;
mod message;
mod schnorr;
mod serializers;

use curve25519_dalek::ristretto::CompressedRistretto;
use keys::KeyPair;
use message::Message;
use schnorr::SchnorrSignature;

fn main() {
    // Load keys
    let signing_key = KeyPair::sk_from_file("signing_key.txt")
        .expect("Failed to load signing key");
    let encryption_key = KeyPair::pk_from_file("encryption_key.txt")
        .expect("Failed to load encryption key");

    // Create message with group ID 3
    let payload = b"Group ID: 3".to_vec();
    let mut message = Message::new(
        0,  // version starts at 0
        payload,
        CompressedRistretto::default(),  // sender set by sign()
        encryption_key.compress(),  // recipient
        SchnorrSignature::emty_signature()  // signature set by sign()
    );

    // Encrypt then sign
    message.encrypt(&encryption_key).expect("Encryption failed");
    message.sign(&signing_key);

    // Save to file
    message.to_file("signed_encrypted_message.json")
        .expect("Failed to write message to file");

    println!("Message successfully encrypted, signed, and saved!");
}
