use std::env;
use std::fs::File;
use std::fs;
use std::io::{self, Write};
use std::str::FromStr;

use bigint::U512;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use hex::decode;
use phf::phf_map;
use secp256k1::{Secp256k1, SecretKey, PublicKey, ecdh::SharedSecret};
use serde_json::Value;
use sha2::{Sha256, Digest};

static CATEGORY_MAPPING: phf::Map<&'static str, &'static str> = phf_map! {
    "rho" => "72686F",
    "mu" => "6d75",
    "um" => "756d",
    "pad" => "706164",
};

// Borrowed from "Programming Rust"
#[derive(Debug)]
struct Arguments {
    output_dir: String,
    input_file: String
}

#[derive(Debug)]
struct Hop {
    payload: String,
    pubkey: String
}

#[derive(Debug)]
struct Input {
    associated_data: String,
    session_key: String,
    hops: Vec<Hop>
}

fn parse_args() -> Arguments {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 2 {
        std::process::exit(1);
    }

    Arguments {
        output_dir: args[0].clone(),
        input_file: args[1].clone()
    }
}

fn trim_string(str: String) -> Result<String, std::io::Error> {
    return Ok(str.as_str().trim_matches('"').to_string());
}

fn parse_input_json(input_file: String) -> Result<Input, std::io::Error> {

    let data = fs::read_to_string(input_file).expect("Unable to read file");
    let json: Value = serde_json::from_str(&data).expect("JSON does not have correct format.");

    let mut hop_vec = Vec::<Hop>::new();
    if let Some(hops) = json["hops"].as_array() {
        for hop in hops {
            hop_vec.push(Hop { payload: trim_string(hop["payload"].to_string()).unwrap(), pubkey: trim_string(hop["pubkey"].to_string()).unwrap() });
        }
    }

    let output = Input {
        associated_data: trim_string(json["associated_data"].to_string()).unwrap(),
        session_key: trim_string(json["session_key"].to_string()).unwrap(),
        hops: hop_vec
    };

    return Ok(output);
}

fn write_to_file(out_path: String, packet: String) -> Result<(), std::io::Error> {
    let mut file = File::create(format!("{}/output.txt", out_path))?;
    let _ = file.write_all(format!("{}\n", packet).as_bytes());
    return Ok(())
}

fn key_generate(secret_hex: String, key_type_hex: String) -> Result<String, std::io::Error> {
    return hmac_digest(CATEGORY_MAPPING.get(&key_type_hex).unwrap().to_string(), secret_hex);
}

fn hmac_digest(key_hex: String, msg_hex: String) -> Result<String, std::io::Error> {
    // convert from String to byte array
    let key_bytes: &[u8] = &hex::decode(key_hex).unwrap();
    let msg_bytes: &[u8] = &hex::decode(msg_hex).unwrap();

    // generate hmac digest from key/msg
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key_bytes).unwrap();
    mac.update(msg_bytes);
    let out_bytes = mac.finalize().into_bytes();

    // convert back to String and return
    return Ok(hex::encode(out_bytes))
}

fn hmac_of_type(shared_secret_hex: String, msg_hex: String, type_str: String) -> Result<String, std::io::Error> {
    let key = key_generate(shared_secret_hex, type_str);
    return hmac_digest(key.unwrap(), msg_hex);
}

fn chacha20(data_hex: String, key_hex: String) -> Result<String, std::io::Error> {
    // convert from String to byte array
    let data_bytes = hex::decode(data_hex).unwrap();
    let key_bytes: &[u8] = &hex::decode(key_hex).unwrap();

    // Create a ChaCha20 cipher object
    let nonce: [u8; 12] = [0x00; 12];
    let mut cipher = ChaCha20::new(key_bytes.into(), &nonce.into());

    // Encrypt the data, convert back to hex String, and return
    let mut buffer = data_bytes.clone();
    cipher.apply_keystream(&mut buffer);
    return Ok(hex::encode(buffer));
}    

fn pseudo_random_byte_stream(shared_secret_hex: String, key_type_str: String, len: u16) -> Result<String, std::io::Error> {
    let key = key_generate(shared_secret_hex, key_type_str);
    let data: Vec<u8> = vec![0; len.into()];
    return chacha20(hex::encode(data), key.unwrap());
}    

fn xor_bytes(hex1: String, hex2: String) -> Result<String, std::io::Error> {
    // convert from String to byte array
    let bytes1 = decode(hex1.clone()).unwrap();
    let bytes2 = decode(hex2.clone()).unwrap();

    // perform xor, convert back to hex String
    let xor_bytes: Vec<u8> = bytes1.iter().zip(bytes2.iter()).map(|(&b1, &b2)| b1 ^ b2).collect();
    let xor_bytes_hex = hex::encode(xor_bytes);

    // pad with zeros to length of longest input and return
    let mut xor_bytes_hex_owned: String = xor_bytes_hex.to_owned();
    let repeat_cnt = ((hex1.len() as i16)-(hex2.len() as i16)).abs() as usize;
    let pad_borrowed_hex  = "0".repeat(repeat_cnt);
    xor_bytes_hex_owned.push_str(&pad_borrowed_hex);

    return Ok(xor_bytes_hex_owned.clone());
}

fn get_sha256(input_hex: String) -> Result<String, std::io::Error> {
    // Convert hex string input to byte array
    let input_bytes = decode(input_hex).unwrap();
    
    // Perform hash
    let mut hasher = Sha256::new();
    hasher.update(&input_bytes);
    let hashed_bytes = hasher.finalize();

    // Encode bytes to hex string and return
    return Ok(hex::encode(hashed_bytes));
}

fn get_shared_secret(ephemeral_key_hex: String, their_pub_hex: String, shared_secrets_hex: &mut Vec<String>) -> Result<String, std::io::Error> {
    // Build key primitives
    let ephemeral_key = SecretKey::from_str(&ephemeral_key_hex).unwrap();
    let their_pubkey = PublicKey::from_str(&their_pub_hex).unwrap();

    // Create the shared secret using the other party's public key and your ephemeral secret key
    // push to shared secret vector
    let shared_secret_bytes = SharedSecret::new(&their_pubkey, &ephemeral_key);
    let shared_secret_hex = hex::encode(shared_secret_bytes);
    shared_secrets_hex.push(shared_secret_hex.clone());

    // Compute blinding factor from shared secret and ephemeral public key
    let ephemeral_key_pub_hex = get_pub_from_priv(ephemeral_key_hex.clone()).unwrap();
    let mut bf_pre_hash_hex_owned: String = ephemeral_key_pub_hex.to_owned();
    let ss_borrowed_hex: &str = shared_secret_hex.as_str();
    bf_pre_hash_hex_owned.push_str(ss_borrowed_hex);
    let blinding_factor_hex = get_sha256(bf_pre_hash_hex_owned).unwrap();

    // Derive next ephemeral_key using blinding factor
    let ephemeral_key_next_hex = blinding_mul(ephemeral_key_hex, blinding_factor_hex).unwrap();

    // Encode next ephemeral_key to hex string and return
    return Ok(ephemeral_key_next_hex);
}

fn get_pub_from_priv(private_key_hex: String) -> Result<String, std::io::Error> {
    // Convert input hex string to byte array
    let private_key_bytes = SecretKey::from_str(&private_key_hex).unwrap();

    // Perform public key derivation
    let secp: Secp256k1<secp256k1::All> = Secp256k1::new();
    let pub_key_bytes = PublicKey::from_secret_key(&secp, &private_key_bytes);

    // Encode to hex string and return
    return Ok(hex::encode(pub_key_bytes.serialize()));
}

fn blinding_mul(ephem_key_hex: String, blinding_factor_hex: String) -> Result<String, std::io::Error> {
    // Initialize curve order N constant
    let n_bytes = decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141".to_string()).unwrap();
    let n_const: U512 = U512::from_big_endian(&n_bytes);
    
    // Convert hex strings to bigints
    let ephem_key_bytes = decode(ephem_key_hex).unwrap();
    let blinding_factor_bytes = decode(blinding_factor_hex).unwrap();
    let ephem_key_int = U512::from_big_endian(&ephem_key_bytes);
    let blinding_factor_int = U512::from_big_endian(&blinding_factor_bytes);

    // Perform multiplication and convert to byte array
    let result_int = (ephem_key_int * blinding_factor_int) % n_const;
    let mut buf: [u8; 64] = [0; 64];
    result_int.to_big_endian(&mut buf);
    let buf_clone = buf.clone();
    let sliced = &buf_clone[32..64];

    // Convert to hex String and return
    return Ok(hex::encode(sliced));
}

fn generate_filler(shared_secrets_hex: Vec<String>, payloads_hex: Vec<String>) -> Result<String, std::io::Error> {
    // determine filler length by summing payload lengths excluding the last
    // node provided payloads include bigsize length but do not include 32-byte HMAC
    let mut length_sum: u16 = 0;
    for i in 0..(payloads_hex.len()-1).into() {
        length_sum += get_byte_len_of_hex_string(payloads_hex[i].clone()).unwrap() + 32;
    }

    // compute filler, excluding terminal hop
    let mut filler: String = "00".repeat(length_sum as usize).to_string();
    let mut running_len: u16 = 0;
    let mut xor_len: u16;
    let mut stream: String;
    for i in 0..(shared_secrets_hex.len()-1).into() {
        stream = pseudo_random_byte_stream(shared_secrets_hex.get(i).unwrap().clone(), "rho".to_string(), 2600).unwrap();
        xor_len = running_len + get_byte_len_of_hex_string(payloads_hex[i].clone()).unwrap() + 32;
        filler = xor_bytes(filler.clone(), stream[((2 * (1300-running_len)) as usize)..((2 * (1300-running_len+xor_len)) as usize)].to_string()).unwrap();
        running_len = xor_len;
    }

    return Ok(filler.clone());
}

fn get_byte_len_of_hex_string(str_hex: String) -> Result<u16, std::io::Error> {
    let ephem_key_bytes = decode(str_hex).unwrap();
    return Ok(ephem_key_bytes.len() as u16);
}

fn build_onion_packet(hop_data: Input) -> Result<String, std::io::Error> {
    // get input data
    let session_key_hex = hop_data.session_key;
    let associated_data_hex = hop_data.associated_data;

    // build payloads array
    let payloads_hex: Vec<String> = hop_data.hops.iter().map(|a| a.payload.clone()).collect();

    // build public_keys array
    let public_keys_hex: Vec<String> = hop_data.hops.iter().map(|a| a.pubkey.clone()).collect();

    // build shared_secrets array
    let mut shared_secrets_hex: Vec<String> = Vec::<String>::new();
    let mut ephemeral_key_hex = session_key_hex.clone();
    for i in 0..public_keys_hex.len() {
        ephemeral_key_hex = get_shared_secret(ephemeral_key_hex.clone(), public_keys_hex.get(i).unwrap().clone(), &mut shared_secrets_hex).unwrap();
    }

    // generate initial filler
    let filler_hex = generate_filler(shared_secrets_hex.clone(), payloads_hex.clone()).unwrap();

    // initialize packet at terminal node
    let padding_hex = pseudo_random_byte_stream(session_key_hex.clone(), "pad".to_string(), 1300).unwrap();
    let terminal_payload_hex = payloads_hex[payloads_hex.len()-1].clone();
    let terminal_shared_secret_hex = shared_secrets_hex[payloads_hex.len()-1].clone();
    let mut packet_hex = terminal_payload_hex.clone() + "00".repeat(32 as usize).as_str() + &padding_hex[0..(2*((1300-(terminal_payload_hex.len()/2+32))) as usize)];
    let stream_terminal_hex = pseudo_random_byte_stream(terminal_shared_secret_hex.clone(), "rho".to_string(), 1300).unwrap();
    packet_hex = xor_bytes(packet_hex.clone(), stream_terminal_hex.clone()).unwrap();
    packet_hex = packet_hex[0..(2*(1300-filler_hex.len()/2) as usize)].to_string() + filler_hex.as_str();
    let mut hmac_next_hex = hmac_of_type(terminal_shared_secret_hex.clone(), packet_hex.clone() + associated_data_hex.clone().as_str(), "mu".to_string()).unwrap();

    // working backwards from penultimate hop, build onion
    let mut stream_hex: String;
    for i in (0..(payloads_hex.len()-1 as usize)).rev() {
        // shift in payload
        packet_hex = payloads_hex[i].to_string() + &hmac_next_hex + &packet_hex[0..(2*((1300-(payloads_hex[i].len()/2+32))) as usize)];

        // xor with stream
        stream_hex = pseudo_random_byte_stream(shared_secrets_hex[i].clone(), "rho".to_string(), 1300).unwrap();
        packet_hex = xor_bytes(packet_hex.clone(), stream_hex.clone()).unwrap();

        // generate next hmac
        hmac_next_hex = hmac_of_type(shared_secrets_hex[i].clone(), packet_hex.to_string() + &associated_data_hex, "mu".to_string()).unwrap();
    }

    // final assembly steps
    let ephemeral_key_pub_hex = get_pub_from_priv(session_key_hex.clone()).unwrap();
    packet_hex = "00".to_string() + &ephemeral_key_pub_hex + &packet_hex + &hmac_next_hex;

    return Ok(packet_hex);
}

fn main() -> io::Result<()> {
    let args = parse_args();
    let input_struct: Input = parse_input_json(args.input_file).unwrap();
    let onion_packet = build_onion_packet(input_struct).unwrap();
    let _ = write_to_file(args.output_dir, onion_packet);

    Ok(())
}
