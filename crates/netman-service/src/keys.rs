use netman_core::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, io::Write, path::Path};
use tempfile::NamedTempFile;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrolledKey {
    pub serial: u32,
    pub slot: u8,
    pub label: String,
    pub identity: String,
    pub recipient: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    pub keys: Vec<EnrolledKey>,
}

impl KeyFile {
    /// Load and validate enrollment metadata.
    /// # Errors
    /// Returns an error for unreadable or invalid metadata.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(storage)?;
        let keys: Self =
            toml::from_str(&text).map_err(|_| Error::Config("invalid key file".into()))?;
        keys.validate()?;
        Ok(keys)
    }

    /// Save enrollment metadata atomically.
    /// # Errors
    /// Returns an error for invalid metadata or a failed write.
    pub fn save(&self, path: &Path) -> Result<()> {
        persist(self.stage(path)?, path)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.keys.is_empty() {
            return Err(Error::Config(
                "at least one enrolled key is required".into(),
            ));
        }
        if self
            .keys
            .iter()
            .any(|key| key.recipient.starts_with("age1tag1"))
            && self
                .keys
                .iter()
                .any(|key| key.recipient.starts_with("age1tagpq1"))
        {
            return Err(Error::Config(
                "age cannot encrypt to both tag and tagpq keys at once".into(),
            ));
        }
        let mut serials = BTreeSet::new();
        for key in &self.keys {
            if !serials.insert(key.serial) {
                return Err(Error::Config("duplicate enrolled key serial".into()));
            }
            parse_recipient(&key.recipient)?;
        }
        Ok(())
    }

    pub(crate) fn stage(&self, path: &Path) -> Result<NamedTempFile> {
        self.validate()?;
        let text =
            toml::to_string(self).map_err(|_| Error::Config("cannot serialize key file".into()))?;
        stage(path, text.as_bytes())
    }
}

#[allow(deprecated)] // Classic X25519 test keys and P-256-only YubiKey recipients are supported.
pub(crate) fn parse_recipient(text: &str) -> Result<Box<dyn age::Recipient>> {
    if text.starts_with("age1tag1") {
        return text
            .parse::<age::tag::Recipient>()
            .map(|recipient| Box::new(recipient) as Box<dyn age::Recipient>)
            .map_err(|_| Error::Config("invalid age recipient".into()));
    }
    if text.starts_with("age1tagpq1") {
        return text
            .parse::<age::tagpq::Recipient>()
            .map(|recipient| Box::new(recipient) as Box<dyn age::Recipient>)
            .map_err(|_| Error::Config("invalid age recipient".into()));
    }
    if let Ok(recipient) = text.parse::<age::plugin::Recipient>()
        && recipient.plugin() == "yubikey"
    {
        return age::plugin::RecipientPluginV1::new("yubikey", &[recipient], &[], age::NoCallbacks)
            .map(|recipient| Box::new(recipient) as Box<dyn age::Recipient>)
            .map_err(|_| Error::Config(crate::yubikey::MISSING_PLUGIN.into()));
    }
    text.parse::<age::x25519::Recipient>()
        .map(|recipient| Box::new(recipient) as Box<dyn age::Recipient>)
        .map_err(|_| Error::Config("invalid age recipient".into()))
}

#[allow(clippy::needless_pass_by_value)] // Used directly with Result::map_err.
pub(crate) fn storage(error: std::io::Error) -> Error {
    Error::Storage(error.to_string())
}

pub(crate) fn parent(path: &Path) -> Result<&Path> {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| Error::Config("vault path needs a parent directory".into()))
}

pub(crate) fn stage(path: &Path, bytes: &[u8]) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(parent(path)?).map_err(storage)?;
    file.write_all(bytes).map_err(storage)?;
    file.as_file().sync_all().map_err(storage)?;
    if fs::read(file.path()).map_err(storage)? != bytes {
        return Err(Error::Storage("vault file verification failed".into()));
    }
    Ok(file)
}

pub(crate) fn persist(file: NamedTempFile, path: &Path) -> Result<()> {
    file.persist(path).map_err(|error| storage(error.error))?;
    sync_parent(path)
}

pub(crate) fn sync_parent(path: &Path) -> Result<()> {
    fs::File::open(parent(path)?)
        .and_then(|file| file.sync_all())
        .map_err(storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_tag_and_tagpq_keys_are_rejected() {
        let keys = KeyFile {
            keys: [RECIPIENTS[0], RECIPIENTS[1]]
                .into_iter()
                .zip([1, 2])
                .map(|(recipient, serial)| EnrolledKey {
                    serial,
                    slot: 1,
                    label: "test".into(),
                    identity: "invented".into(),
                    recipient: recipient.into(),
                })
                .collect(),
        };
        let message = keys.validate().unwrap_err().to_string();
        assert!(
            message.contains("tag") && message.contains("tagpq"),
            "{message}"
        );
    }

    const RECIPIENTS: [&str; 3] = {
        // Public test vectors from age 0.13.0 native/tag.rs and native/tagpq.rs,
        // and age-plugin-yubikey 0.6.0 tests/integration.rs.
        [
            "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e",
            "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xmcmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sjztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5sg59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84fylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey0x39khx8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95nahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnlv93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdjlqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfsrs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22gwkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpqh9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewzp766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx",
            "age1yubikey1q2w7u3vpya839jxxuq8g0sedh3d740d4xvn639sqhr95ejj8vu3hyfumptt",
        ]
    };

    #[test]
    fn yubikey_recipients_parse_and_damage_is_rejected() {
        for recipient in RECIPIENTS {
            // Legacy parsing resolves the plugin binary but does not start it.
            // On machines without the binary, verify syntax and the resolution error.
            if recipient.starts_with("age1yubikey1") {
                assert_eq!(
                    recipient
                        .parse::<age::plugin::Recipient>()
                        .unwrap()
                        .plugin(),
                    "yubikey"
                );
                if let Err(error) = parse_recipient(recipient) {
                    assert!(
                        matches!(error, Error::Config(message) if message == crate::yubikey::MISSING_PLUGIN)
                    );
                }
            } else {
                assert!(parse_recipient(recipient).is_ok());
            }
            let mut damaged = recipient.to_owned();
            damaged.pop();
            assert!(parse_recipient(&damaged).is_err());
        }
    }
}
