//! Cognito's SRP-6a variant (what Amplify JS v6 sends): the 3072-bit RFC 5054
//! group, SHA-256, padded-hex hashing and an HKDF-derived claim key.

use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use nsh_amplify_core::{AmplifyError, sigv4::civil_from_days};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

use crate::error::{INVALID_ARGUMENT, INVALID_RESPONSE};
use crate::random::RandomSource;

const N_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";
const PRIVATE_KEY_BYTES: usize = 128;
const HKDF_INFO: &[u8] = b"Caldera Derived Key\x01";

pub struct SrpClient {
    a: BigUint,
    big_a: BigUint,
    pool_name: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PasswordClaim {
    pub secret_block: String,
    pub timestamp: String,
    pub signature: String,
}

impl std::fmt::Debug for PasswordClaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordClaim")
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

impl SrpClient {
    pub fn new(user_pool_id: &str, random: &dyn RandomSource) -> Result<Self, AmplifyError> {
        let mut private = [0_u8; PRIVATE_KEY_BYTES];
        random.fill(&mut private)?;
        Self::with_private_key(user_pool_id, &private)
    }

    pub fn with_private_key(user_pool_id: &str, private: &[u8]) -> Result<Self, AmplifyError> {
        Self::for_group(pool_name(user_pool_id)?.to_owned(), private)
    }

    pub(crate) fn for_device_group(
        group_key: &str,
        random: &dyn RandomSource,
    ) -> Result<Self, AmplifyError> {
        let mut private = [0_u8; PRIVATE_KEY_BYTES];
        random.fill(&mut private)?;
        Self::for_group(group_key.to_owned(), &private)
    }

    fn for_group(pool_name: String, private: &[u8]) -> Result<Self, AmplifyError> {
        let a = BigUint::from_bytes_be(private);
        let big_a = g().modpow(&a, &n());
        // An all-zero key gives A = 1, which RFC 5054 rejects like A = 0.
        if big_a <= BigUint::from(1_u8) {
            return Err(AmplifyError::new(
                INVALID_ARGUMENT,
                "the SRP private key is degenerate",
            ));
        }
        Ok(Self {
            a,
            big_a,
            pool_name,
        })
    }

    /// `SRP_A` as Cognito takes it: unpadded lowercase hex.
    pub fn srp_a(&self) -> String {
        self.big_a.to_str_radix(16)
    }

    pub fn password_claim(
        &self,
        user_id_for_srp: &str,
        password: &str,
        salt_hex: &str,
        srp_b_hex: &str,
        secret_block: &str,
        unix_ms: i64,
    ) -> Result<PasswordClaim, AmplifyError> {
        let n = n();
        let big_b = parse_hex(srp_b_hex, "SRP_B")?;
        if &big_b % &n == BigUint::ZERO {
            return Err(bad_reply("SRP_B is a multiple of N"));
        }
        let salt = parse_hex(salt_hex, "SALT")?;
        let u = hash_padded(&[&self.big_a, &big_b]);
        if u == BigUint::ZERO {
            return Err(bad_reply("the SRP scrambler is zero"));
        }
        let identity = hex::encode(Sha256::digest(
            format!("{}{user_id_for_srp}:{password}", self.pool_name).as_bytes(),
        ));
        let x = hash_hex(&format!("{}{identity}", pad_hex(&salt)));
        let k = hash_padded(&[&n, &g()]);
        let kv = (k * g().modpow(&x, &n)) % &n;
        let base = ((&big_b % &n) + &n - kv) % &n;
        let s = base.modpow(&(&self.a + &u * &x), &n);
        let key = hkdf(&bytes_of(&s), &bytes_of(&u));
        let block = STANDARD
            .decode(secret_block)
            .map_err(|_| bad_reply("SECRET_BLOCK is not base64"))?;
        let timestamp = cognito_timestamp(unix_ms);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).expect("any key length");
        mac.update(self.pool_name.as_bytes());
        mac.update(user_id_for_srp.as_bytes());
        mac.update(&block);
        mac.update(timestamp.as_bytes());
        Ok(PasswordClaim {
            secret_block: secret_block.to_owned(),
            timestamp,
            signature: STANDARD.encode(mac.finalize().into_bytes()),
        })
    }
}

pub(crate) struct DeviceVerifier {
    pub verifier: String,
    pub salt: String,
}

pub(crate) fn device_verifier(
    group_key: &str,
    device_key: &str,
    password: &str,
    salt: &[u8],
) -> DeviceVerifier {
    let salt = BigUint::from_bytes_be(salt);
    let identity = hex::encode(Sha256::digest(
        format!("{group_key}{device_key}:{password}").as_bytes(),
    ));
    let x = hash_hex(&format!("{}{identity}", pad_hex(&salt)));
    DeviceVerifier {
        verifier: STANDARD.encode(bytes_of(&g().modpow(&x, &n()))),
        salt: STANDARD.encode(bytes_of(&salt)),
    }
}

/// The pool name is the part of the pool id after `_` (`us-east-1_AbC` -> `AbC`).
pub fn pool_name(user_pool_id: &str) -> Result<&str, AmplifyError> {
    user_pool_id
        .split_once('_')
        .map(|(_, name)| name)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| AmplifyError::new(INVALID_ARGUMENT, "the user pool id has no `_`"))
}

/// `Tue Mar 5 01:02:03 UTC 2024`: Cognito wants the day of month unpadded.
pub fn cognito_timestamp(unix_ms: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = unix_ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{} {} {day} {:02}:{:02}:{:02} UTC {year}",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[month as usize - 1],
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub(crate) fn n() -> BigUint {
    BigUint::parse_bytes(N_HEX.as_bytes(), 16).expect("N is hex")
}

pub(crate) fn g() -> BigUint {
    BigUint::from(2_u8)
}

/// Even-length hex with a leading `00` when the top bit is set, so it never reads as negative.
pub(crate) fn pad_hex(value: &BigUint) -> String {
    let hex = value.to_str_radix(16);
    let hex = if hex.len() % 2 == 1 {
        format!("0{hex}")
    } else {
        hex
    };
    if matches!(hex.as_bytes()[0], b'8'..=b'9' | b'a'..=b'f') {
        format!("00{hex}")
    } else {
        hex
    }
}

pub(crate) fn hash_padded(values: &[&BigUint]) -> BigUint {
    hash_hex(&values.iter().map(|v| pad_hex(v)).collect::<String>())
}

fn hash_hex(hex_text: &str) -> BigUint {
    let bytes = hex::decode(hex_text).expect("padded hex is even");
    BigUint::from_bytes_be(&Sha256::digest(&bytes))
}

pub(crate) fn bytes_of(value: &BigUint) -> Vec<u8> {
    hex::decode(pad_hex(value)).expect("padded hex is even")
}

pub(crate) fn hkdf(ikm: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut extract = <Hmac<Sha256> as KeyInit>::new_from_slice(salt).expect("any key length");
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();
    let mut expand = <Hmac<Sha256> as KeyInit>::new_from_slice(&prk).expect("any key length");
    expand.update(HKDF_INFO);
    expand.finalize().into_bytes()[..16].to_vec()
}

fn parse_hex(text: &str, what: &str) -> Result<BigUint, AmplifyError> {
    BigUint::parse_bytes(text.as_bytes(), 16)
        .ok_or_else(|| bad_reply(&format!("{what} is not hex")))
}

fn bad_reply(message: &str) -> AmplifyError {
    AmplifyError::new(INVALID_RESPONSE, message)
}

/// A Cognito stand-in that verifies claims: tests drive the client against it.
#[cfg(test)]
pub(crate) mod server {
    use super::*;

    pub(crate) struct Server {
        pub pool_name: String,
        pub user_id: String,
        pub salt: BigUint,
        pub verifier: BigUint,
        pub b: BigUint,
        pub big_b: BigUint,
    }

    impl Server {
        pub(crate) fn new(
            pool_name: &str,
            user_id: &str,
            password: &str,
            salt: &[u8],
            b: &[u8],
        ) -> Self {
            let n = n();
            let salt = BigUint::from_bytes_be(salt);
            let identity = hex::encode(Sha256::digest(
                format!("{pool_name}{user_id}:{password}").as_bytes(),
            ));
            let x = hash_hex(&format!("{}{identity}", pad_hex(&salt)));
            let verifier = g().modpow(&x, &n);
            let b = BigUint::from_bytes_be(b);
            let k = hash_padded(&[&n, &g()]);
            let big_b = (k * &verifier + g().modpow(&b, &n)) % &n;
            Self {
                pool_name: pool_name.to_owned(),
                user_id: user_id.to_owned(),
                salt,
                verifier,
                b,
                big_b,
            }
        }

        pub(crate) fn expected_signature(
            &self,
            srp_a_hex: &str,
            secret_block: &str,
            timestamp: &str,
        ) -> String {
            let n = n();
            let big_a = BigUint::parse_bytes(srp_a_hex.as_bytes(), 16).unwrap();
            let u = hash_padded(&[&big_a, &self.big_b]);
            let s = (big_a * self.verifier.modpow(&u, &n)).modpow(&self.b, &n);
            let key = hkdf(&bytes_of(&s), &bytes_of(&u));
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
            mac.update(self.pool_name.as_bytes());
            mac.update(self.user_id.as_bytes());
            mac.update(&STANDARD.decode(secret_block).unwrap());
            mac.update(timestamp.as_bytes());
            STANDARD.encode(mac.finalize().into_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_all_zero_private_key_is_degenerate() {
        let error = SrpClient::with_private_key("us-east-1_EXAMPLE01", &[0; 128]).err();
        assert_eq!(error.unwrap().code, INVALID_ARGUMENT);
    }

    const POOL: &str = "us-east-1_EXAMPLE01";

    fn fixed(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)))
            .collect()
    }

    #[test]
    fn the_pool_name_is_the_part_after_the_underscore() {
        assert_eq!(pool_name("us-east-1_AbC123").unwrap(), "AbC123");
        assert_eq!(
            pool_name("nounderscore").unwrap_err().code,
            INVALID_ARGUMENT
        );
        assert_eq!(pool_name("us-east-1_").unwrap_err().code, INVALID_ARGUMENT);
    }

    #[test]
    fn the_timestamp_leaves_the_day_unpadded_and_pads_the_clock() {
        // 2024-03-05T01:02:03Z
        assert_eq!(
            cognito_timestamp(1_709_600_523_000),
            "Tue Mar 5 01:02:03 UTC 2024"
        );
        assert_eq!(cognito_timestamp(0), "Thu Jan 1 00:00:00 UTC 1970");
        // 2015-08-30T12:36:00Z
        assert_eq!(
            cognito_timestamp(1_440_938_160_999),
            "Sun Aug 30 12:36:00 UTC 2015"
        );
    }

    #[test]
    fn pad_hex_keeps_values_positive_and_even() {
        assert_eq!(pad_hex(&BigUint::from(0x0f_u8)), "0f");
        assert_eq!(pad_hex(&BigUint::from(0x7f_u8)), "7f");
        assert_eq!(pad_hex(&BigUint::from(0x80_u8)), "0080");
        assert_eq!(pad_hex(&BigUint::from(0x123_u16)), "0123");
        assert_eq!(pad_hex(&BigUint::from(0xabcd_u16)), "00abcd");
        assert!(pad_hex(&n()).starts_with("00ffffffff"));
    }

    #[test]
    fn the_group_is_the_3072_bit_rfc_5054_prime() {
        assert_eq!(n().bits(), 3072);
        assert_eq!(g(), BigUint::from(2_u8));
    }

    #[test]
    fn a_claim_verifies_against_an_independent_server_computation() {
        let server = Server::new(
            "EXAMPLE01",
            "user-id-for-srp",
            "Passw0rd!",
            &fixed(7, 16),
            &fixed(9, 32),
        );
        let client = SrpClient::with_private_key(POOL, &fixed(3, 128)).unwrap();
        let block = STANDARD.encode(fixed(11, 40));
        let claim = client
            .password_claim(
                "user-id-for-srp",
                "Passw0rd!",
                &server.salt.to_str_radix(16),
                &server.big_b.to_str_radix(16),
                &block,
                1_709_600_523_000,
            )
            .unwrap();
        assert_eq!(claim.timestamp, "Tue Mar 5 01:02:03 UTC 2024");
        assert_eq!(claim.secret_block, block);
        assert_eq!(
            claim.signature,
            server.expected_signature(&client.srp_a(), &block, &claim.timestamp)
        );
        let wrong = client
            .password_claim(
                "user-id-for-srp",
                "wrong",
                &server.salt.to_str_radix(16),
                &server.big_b.to_str_radix(16),
                &block,
                1_709_600_523_000,
            )
            .unwrap();
        assert_ne!(wrong.signature, claim.signature);
    }

    // Golden values from amazon-cognito-identity-js 6.3.22's AuthenticationHelper fed the same
    // private key; the signature is HMAC(hkdf, pool + user + block + timestamp) as CognitoUser does.
    #[test]
    fn the_claim_matches_amazon_cognito_identity_js() {
        let private: Vec<u8> = (0..128).map(|i: u32| (i * 37 + 5) as u8).collect();
        let b: Vec<u8> = (0..32).map(|i: u32| (i * 11 + 3) as u8).collect();
        let client = SrpClient::with_private_key(POOL, &private).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(client.srp_a().as_bytes())),
            "847bbb0624d08a2bf17152374953cba239f40a64806aa2bd01a9c4ad6ec88603"
        );
        assert_eq!(
            hash_padded(&[&n(), &g()]).to_str_radix(16),
            "538282c4354742d7cbbde2359fcf67f9f5b3a6b08791e5011b43b8a5b66d9ee6"
        );
        let big_b = g().modpow(&BigUint::from_bytes_be(&b), &n());
        let claim = client
            .password_claim(
                "srp-user-id",
                "Passw0rd!",
                "a1b2c3d4e5f60718293a4b5c6d7e8f90",
                &big_b.to_str_radix(16),
                &STANDARD.encode(b"opaque secret block"),
                1_709_600_523_000,
            )
            .unwrap();
        assert_eq!(
            claim.signature,
            "VT+2BL+pbZQSjEw16t+Kbf7pNHXUYGcIIRm1Z+l453k="
        );
    }

    #[test]
    fn the_same_inputs_give_the_same_claim() {
        let client = SrpClient::with_private_key(POOL, &fixed(3, 128)).unwrap();
        let again = SrpClient::with_private_key(POOL, &fixed(3, 128)).unwrap();
        assert_eq!(client.srp_a(), again.srp_a());
        let claim = |c: &SrpClient| {
            c.password_claim("u", "p", "abcd", "1234567890abcdef", "AAAA", 0)
                .unwrap()
        };
        assert_eq!(claim(&client), claim(&again));
    }

    #[test]
    fn hostile_server_values_are_invalid_responses() {
        let client = SrpClient::with_private_key(POOL, &fixed(3, 128)).unwrap();
        let n_hex = n().to_str_radix(16);
        let cases = [
            ("abcd", n_hex.as_str(), "AAAA"),
            ("abcd", "0", "AAAA"),
            ("zz", "1234", "AAAA"),
            ("abcd", "nothex", "AAAA"),
            ("abcd", "1234", "not base64!"),
        ];
        for (salt, b, block) in cases {
            let error = client
                .password_claim("u", "p", salt, b, block, 0)
                .unwrap_err();
            assert_eq!(error.code, INVALID_RESPONSE, "{salt} {b} {block}");
        }
    }

    #[test]
    fn a_device_verifier_answers_the_device_password_challenge() {
        let salt = fixed(7, 16);
        let made = device_verifier("group-1", "device-1", "device-secret", &salt);
        let server = Server::new("group-1", "device-1", "device-secret", &salt, &fixed(9, 32));
        assert_eq!(made.verifier, STANDARD.encode(bytes_of(&server.verifier)));
        assert_eq!(made.salt, STANDARD.encode(bytes_of(&server.salt)));
    }

    #[test]
    fn the_claim_debug_hides_the_signature() {
        let client = SrpClient::with_private_key(POOL, &fixed(3, 128)).unwrap();
        let claim = client
            .password_claim("u", "p", "abcd", "1234", "AAAA", 0)
            .unwrap();
        assert!(!format!("{claim:?}").contains(&claim.signature));
    }

    use server::Server;
}
