// SPDX-License-Identifier: Apache-2.0
use crate::profile::{BODY_LEN, Identity, NAME, Recipient, TAG};
use age_core::format::{FileKey, Stanza};
use age_plugin::{Callbacks, PluginHandler, identity, recipient};
use std::{
    collections::{HashMap, HashSet},
    io,
};

pub struct Handler;
impl PluginHandler for Handler {
    type RecipientV1 = Recipients;
    type IdentityV1 = Identities;

    fn recipient_v1(self) -> io::Result<Recipients> {
        Ok(Recipients(Vec::new()))
    }
    fn identity_v1(self) -> io::Result<Identities> {
        Ok(Identities(Vec::new()))
    }
}

fn check_name(name: &str) -> Result<(), &'static str> {
    if name == NAME {
        Ok(())
    } else {
        Err("unexpected plugin name")
    }
}

pub struct Recipients(Vec<Recipient>);
impl recipient::RecipientPluginV1 for Recipients {
    fn add_recipient(
        &mut self,
        index: usize,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        let key = check_name(name)
            .and_then(|_| Recipient::parse(bytes))
            .map_err(|s| recipient::Error::Recipient {
                index,
                message: s.into(),
            })?;
        self.0.push(key);
        Ok(())
    }

    fn add_identity(
        &mut self,
        index: usize,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        let key = check_name(name)
            .and_then(|_| Identity::parse(bytes))
            .map_err(|s| recipient::Error::Identity {
                index,
                message: s.into(),
            })?;
        self.0.push(key.recipient());
        Ok(())
    }

    fn labels(&mut self) -> HashSet<String> {
        HashSet::from(["postquantum".into()])
    }

    fn wrap_file_keys(
        &mut self,
        keys: Vec<FileKey>,
        _: impl Callbacks<recipient::Error>,
    ) -> io::Result<Result<Vec<Vec<Stanza>>, Vec<recipient::Error>>> {
        let mut files = Vec::with_capacity(keys.len());
        for key in keys {
            let mut stanzas = Vec::with_capacity(self.0.len());
            for recipient in &self.0 {
                match recipient.wrap(&key) {
                    Ok(body) => stanzas.push(Stanza {
                        tag: TAG.into(),
                        args: vec![],
                        body,
                    }),
                    Err(message) => {
                        return Ok(Err(vec![recipient::Error::Internal {
                            message: message.into(),
                        }]));
                    }
                }
            }
            files.push(stanzas);
        }
        Ok(Ok(files))
    }
}

pub struct Identities(Vec<Identity>);
impl identity::IdentityPluginV1 for Identities {
    fn add_identity(
        &mut self,
        index: usize,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), identity::Error> {
        let key = check_name(name)
            .and_then(|_| Identity::parse(bytes))
            .map_err(|s| identity::Error::Identity {
                index,
                message: s.into(),
            })?;
        self.0.push(key);
        Ok(())
    }

    fn unwrap_file_keys(
        &mut self,
        files: Vec<Vec<Stanza>>,
        _: impl Callbacks<identity::Error>,
    ) -> io::Result<HashMap<usize, Result<FileKey, Vec<identity::Error>>>> {
        let mut out = HashMap::new();
        for (file_index, stanzas) in files.iter().enumerate() {
            for (stanza_index, stanza) in stanzas.iter().enumerate().filter(|(_, s)| s.tag == TAG) {
                let body: Option<&[u8; BODY_LEN]> = stanza.body.as_slice().try_into().ok();
                let Some(body) = body.filter(|_| stanza.args.is_empty()) else {
                    out.insert(
                        file_index,
                        Err(vec![identity::Error::Stanza {
                            file_index,
                            stanza_index,
                            message: "invalid Kaiburr stanza arguments or body length".into(),
                        }]),
                    );
                    break;
                };
                if let Some(key) = self.0.iter().find_map(|id| id.unwrap(body)) {
                    out.insert(file_index, Ok(key));
                    break;
                }
            }
        }
        Ok(out)
    }
}
