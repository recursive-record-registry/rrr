use crate::cbor::{TAG_RRR_REGISTRY, TAG_SELF_DESCRIBED_CBOR};
use crate::crypto::kdf::KdfAlgorithm;
use crate::crypto::password_hash::PasswordHashAlgorithm;
use crate::crypto::signature::VerifyingKey;
use crate::error::{Error, GenericError, InvalidParameterError, OptionExt, Result};
use crate::record::segment::{CollisionIndex, FragmentFileNameBytes, RecordVersion};
use crate::record::{
    HashRecordPath, ListRecordVersionsOptions, LoadRecordOptions, Record, RecordListVersionsItem,
    RecordReadVersionSuccess, RecordSalt, SaveRecordOptions,
};
use crate::utils::blocking_io::{decode_blocking, encode_blocking};
use crate::utils::fd_lock::{FileLock, ReadLock, WriteLock};
use crate::utils::fs::replace_file;
use crate::utils::serde::{BytesOrHexString, Secret};
use casey::pascal;
use coset::{CoseKey, cbor::tag};
use derive_more::{Deref, DerefMut};
#[cfg(feature = "proptest")]
use proptest::{
    arbitrary::{Arbitrary, any},
    collection::vec,
    prop_compose,
    strategy::{BoxedStrategy, Just, Strategy},
};
use rand::CryptoRng;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use std::fmt::Display;
#[cfg(feature = "proptest")]
use std::ops::{Add, RangeInclusive};
use std::{
    fmt::Debug,
    path::{Path, PathBuf},
};
use thiserror::Error;
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncWrite},
};
use tracing::instrument;

/// Recommended length of the Argon2 pepper.
/// The pepper is part of the public registry config, see [`Argon2Params::pepper`].
///
/// [`Argon2Params::pepper`]: crate::crypto::password_hash::argon2::Argon2Params::pepper
pub const BYTES_HASH_PEPPER_RECOMMENDED: usize = 32;

pub trait ConfigParamTrait {
    type T: Ord + Debug + Send + Sync + 'static;
    const LABEL: &'static str;
    // Better readability than `std::any::type_name`, because it does not contain the full path to the type.
    const TYPE_NAME: &'static str;
    const MIN: Self::T;
    const RECOMMENDED: Self::T;
}

#[derive(Error)]
pub struct ConfigParamTooLowError<P: ConfigParamTrait>(P::T);

impl<P> Display for ConfigParamTooLowError<P>
where
    P: ConfigParamTrait,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "parameter {label:?} is set to the value {value:?} lower than the minimum value of {min:?}",
            label = P::LABEL,
            value = self.0,
            min = P::MIN
        )
    }
}

impl<P> Debug for ConfigParamTooLowError<P>
where
    P: ConfigParamTrait,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ConfigParamTooLowError<{type_name}>({inner:?})",
            type_name = P::TYPE_NAME,
            inner = self.0
        )
    }
}

#[derive(Deref, DerefMut)]
pub struct ConfigParam<P: ConfigParamTrait>(P::T);

impl<P> ConfigParam<P>
where
    P: ConfigParamTrait,
{
    pub fn try_from(value: P::T) -> std::result::Result<Self, ConfigParamTooLowError<P>> {
        if value < P::MIN {
            return Err(ConfigParamTooLowError(value));
        }

        if value < P::RECOMMENDED {
            tracing::warn!(
                "parameter {label:?} is set to the value {value:?} lower than the recommended value of {recommended:?}",
                label = P::LABEL,
                value = value,
                recommended = P::RECOMMENDED,
            );
        }

        Ok(Self(value))
    }
}

impl<P> Default for ConfigParam<P>
where
    P: ConfigParamTrait,
{
    fn default() -> Self {
        Self(P::RECOMMENDED)
    }
}

impl<P> Serialize for ConfigParam<P>
where
    P: ConfigParamTrait,
    P::T: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de, P> Deserialize<'de> for ConfigParam<P>
where
    P: ConfigParamTrait,
    P::T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = P::T::deserialize(deserializer)?;

        Self::try_from(value).map_err(serde::de::Error::custom)
    }
}

impl<P> Clone for ConfigParam<P>
where
    P: ConfigParamTrait,
    P::T: Clone,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P> Debug for ConfigParam<P>
where
    P: ConfigParamTrait,
    P::T: Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ConfigParam<{type_name}>({inner:?})",
            type_name = P::TYPE_NAME,
            inner = self.0
        )
    }
}

impl<P> PartialEq for ConfigParam<P>
where
    P: ConfigParamTrait,
    P::T: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.0.eq(&other.0)
    }
}

impl<P> Eq for ConfigParam<P>
where
    P: ConfigParamTrait,
    P::T: Eq,
{
}

#[cfg(feature = "proptest")]
pub fn arb_config_param<P>(max: P::T) -> impl Strategy<Value = ConfigParam<P>>
where
    P: ConfigParamTrait,
    RangeInclusive<P::T>: Strategy<Value = P::T>,
{
    (P::MIN..=max).prop_map(ConfigParam)
}

#[cfg(feature = "proptest")]
impl<P> Arbitrary for ConfigParam<P>
where
    P: ConfigParamTrait + 'static,
    P::T: Add<P::T, Output = P::T>,
    RangeInclusive<P::T>: Strategy<Value = P::T>,
{
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
        arb_config_param(P::RECOMMENDED + P::RECOMMENDED).boxed()
    }
}

macro_rules! define_config_params {
    ($($label:ident: $ty:ty = $recommended:literal >= $min:literal),+$(,)?) => {
        use stringify as Stringify;

        $(
            const _: () = const { assert!($min <= $recommended); };
            pascal!(pub struct $label;);

            impl ConfigParamTrait for pascal!($label) {
                type T = $ty;
                const LABEL: &'static str = stringify!($label);
                const TYPE_NAME: &'static str = pascal!(stringify!($label));
                const MIN: Self::T = $min;
                const RECOMMENDED: Self::T = $recommended;
            }
        )+
    };
}

define_config_params! {
    output_length_in_bytes: u64 = 32 >= 16,
    record_salt_length_in_bytes: u64 = 32 >= 16,
    file_name_length_in_bytes: u64 = 8 >= 1,
    file_tag_length_in_bytes: u64 = 32 >= 16,
    segment_padding_to_bytes: u64 = 1024 >= 256,
}

#[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryConfigHash {
    pub algorithm: PasswordHashAlgorithm,
    pub output_length_in_bytes: ConfigParam<OutputLengthInBytes>, // TODO/FIXME: Bad type name
}

#[derive(Clone, Debug)]
pub struct RegistryConfigKdfBuilder {
    algorithm: Option<KdfAlgorithm>,
    file_name_length_in_bytes: <FileNameLengthInBytes as ConfigParamTrait>::T,
    file_tag_length_in_bytes: <FileTagLengthInBytes as ConfigParamTrait>::T,
    record_salt_length_in_bytes: <RecordSaltLengthInBytes as ConfigParamTrait>::T,
}

impl Default for RegistryConfigKdfBuilder {
    fn default() -> Self {
        Self {
            algorithm: Default::default(),
            file_name_length_in_bytes: <FileNameLengthInBytes as ConfigParamTrait>::RECOMMENDED,
            file_tag_length_in_bytes: <FileTagLengthInBytes as ConfigParamTrait>::RECOMMENDED,
            record_salt_length_in_bytes: <RecordSaltLengthInBytes as ConfigParamTrait>::RECOMMENDED,
        }
    }
}

impl RegistryConfigKdfBuilder {
    pub fn with_algorithm(&mut self, algorithm: KdfAlgorithm) -> &mut Self {
        self.algorithm = Some(algorithm);
        self
    }

    pub fn with_file_name_length_in_bytes(
        &mut self,
        file_name_length_in_bytes: <FileNameLengthInBytes as ConfigParamTrait>::T,
    ) -> &mut Self {
        self.file_name_length_in_bytes = file_name_length_in_bytes;
        self
    }

    pub fn with_file_tag_length_in_bytes(
        &mut self,
        file_tag_length_in_bytes: <FileTagLengthInBytes as ConfigParamTrait>::T,
    ) -> &mut Self {
        self.file_tag_length_in_bytes = file_tag_length_in_bytes;
        self
    }

    pub fn with_record_salt_length_in_bytes(
        &mut self,
        record_salt_length_in_bytes: <RecordSaltLengthInBytes as ConfigParamTrait>::T,
    ) -> &mut Self {
        self.record_salt_length_in_bytes = record_salt_length_in_bytes;
        self
    }

    /// Fails if any of the lengths is lower than its minimum, or if `root_salt` is shorter than
    /// `record_salt_length_in_bytes`.
    pub fn build(&self, root_salt: RecordSalt) -> Result<RegistryConfigKdf> {
        let algorithm = self.algorithm.unwrap_builder_parameter("algorithm")?;
        let file_name_length_in_bytes = ConfigParam::try_from(self.file_name_length_in_bytes)
            .map_err(InvalidParameterError::from)?;
        let file_tag_length_in_bytes = ConfigParam::try_from(self.file_tag_length_in_bytes)
            .map_err(InvalidParameterError::from)?;
        let record_salt_length_in_bytes = ConfigParam::try_from(self.record_salt_length_in_bytes)
            .map_err(InvalidParameterError::from)?;
        let unvalidated = RegistryConfigKdfUnvalidated {
            root_salt,
            algorithm,
            file_name_length_in_bytes,
            file_tag_length_in_bytes,
            record_salt_length_in_bytes,
        };

        Ok(unvalidated.try_into()?)
    }

    pub fn build_with_random_root_salt(&self, csprng: impl CryptoRng) -> Result<RegistryConfigKdf> {
        self.build(RegistryConfigKdf::generate_random_root_salt(
            csprng,
            Some(self.record_salt_length_in_bytes),
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "RegistryConfigKdfUnvalidated")]
pub struct RegistryConfigKdf {
    algorithm: KdfAlgorithm,
    file_name_length_in_bytes: ConfigParam<FileNameLengthInBytes>,
    file_tag_length_in_bytes: ConfigParam<FileTagLengthInBytes>,
    record_salt_length_in_bytes: ConfigParam<RecordSaltLengthInBytes>,
    root_salt: RecordSalt,
}

/// A [`RegistryConfigKdf`], the root salt of which may be too short.
#[derive(Deserialize)]
struct RegistryConfigKdfUnvalidated {
    algorithm: KdfAlgorithm,
    file_name_length_in_bytes: ConfigParam<FileNameLengthInBytes>,
    file_tag_length_in_bytes: ConfigParam<FileTagLengthInBytes>,
    record_salt_length_in_bytes: ConfigParam<RecordSaltLengthInBytes>,
    root_salt: RecordSalt,
}

impl TryFrom<RegistryConfigKdfUnvalidated> for RegistryConfigKdf {
    type Error = InvalidParameterError;

    fn try_from(value: RegistryConfigKdfUnvalidated) -> std::result::Result<Self, Self::Error> {
        let RegistryConfigKdfUnvalidated {
            algorithm,
            file_name_length_in_bytes,
            file_tag_length_in_bytes,
            record_salt_length_in_bytes,
            root_salt,
        } = value;
        let root_salt_length = root_salt.len() as u64;

        if root_salt_length < *record_salt_length_in_bytes {
            return Err(InvalidParameterError {
                label: "root_salt",
                source: Box::new(GenericError::from(format!(
                    "length of {root_salt_length} bytes is lower than `{label}`, which is {min}",
                    label = RecordSaltLengthInBytes::LABEL,
                    min = *record_salt_length_in_bytes,
                ))),
            });
        }

        Ok(Self {
            algorithm,
            file_name_length_in_bytes,
            file_tag_length_in_bytes,
            record_salt_length_in_bytes,
            root_salt,
        })
    }
}

impl RegistryConfigKdf {
    pub fn builder() -> RegistryConfigKdfBuilder {
        Default::default()
    }

    pub fn generate_random_root_salt(
        mut csprng: impl CryptoRng,
        record_salt_length_in_bytes: Option<u64>,
    ) -> RecordSalt {
        let record_salt_length_in_bytes =
            record_salt_length_in_bytes.unwrap_or(RecordSaltLengthInBytes::RECOMMENDED);
        let mut bytes = vec![0_u8; record_salt_length_in_bytes as usize].into_boxed_slice();
        csprng.fill_bytes(&mut bytes);
        RecordSalt(Secret(BytesOrHexString(bytes)))
    }

    pub fn get_algorithm(&self) -> &KdfAlgorithm {
        &self.algorithm
    }

    pub fn get_file_name_length_in_bytes(&self) -> <FileNameLengthInBytes as ConfigParamTrait>::T {
        *self.file_name_length_in_bytes
    }

    pub fn get_file_tag_length_in_bytes(&self) -> <FileTagLengthInBytes as ConfigParamTrait>::T {
        *self.file_tag_length_in_bytes
    }

    pub fn get_record_salt_length_in_bytes(
        &self,
    ) -> <RecordSaltLengthInBytes as ConfigParamTrait>::T {
        *self.record_salt_length_in_bytes
    }

    pub fn get_root_salt(&self) -> &RecordSalt {
        &self.root_salt
    }
}

#[cfg(feature = "proptest")]
prop_compose! {
    fn arb_registry_config_kdf()(
        algorithm in any::<KdfAlgorithm>(),
        record_salt_length_in_bytes in arb_config_param(128),
        file_name_length_in_bytes in arb_config_param(64),
        file_tag_length_in_bytes in arb_config_param(64),
    )(
        root_salt in vec(any::<u8>(), (*record_salt_length_in_bytes as usize)..=128),
        algorithm in Just(algorithm),
        record_salt_length_in_bytes in Just(record_salt_length_in_bytes),
        file_name_length_in_bytes in Just(file_name_length_in_bytes),
        file_tag_length_in_bytes in Just(file_tag_length_in_bytes),
    ) -> RegistryConfigKdf {
        RegistryConfigKdf {
            algorithm,
            file_name_length_in_bytes,
            file_tag_length_in_bytes,
            record_salt_length_in_bytes,
            root_salt: RecordSalt(Secret(BytesOrHexString(root_salt.into()))),
        }
    }
}

#[cfg(feature = "proptest")]
impl Arbitrary for RegistryConfigKdf {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with((): Self::Parameters) -> Self::Strategy {
        arb_registry_config_kdf().boxed()
    }
}

#[cfg_attr(feature = "proptest", derive(proptest_derive::Arbitrary))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryConfig {
    pub hash: RegistryConfigHash,
    pub kdf: RegistryConfigKdf,
    pub verifying_keys: Vec<VerifyingKey>,
}

/// An intermediate type used for the serialization/deserialization of `RegistryConfig`.
/// This allows for the usage of [`serde`] and [`serde_with`] macros along with wrapping the
/// result in a CBOR tag. See the implementation of [`Serialize`] and [`Deserialize`] for
/// [`RegistryConfig`].
#[serde_as]
#[derive(Serialize, Deserialize)]
struct RegistryConfigSerde {
    hash: RegistryConfigHash,
    kdf: RegistryConfigKdf,
    #[serde_as(as = "Vec<CoseKey>")]
    verifying_keys: Vec<VerifyingKey>,
}

impl From<RegistryConfig> for RegistryConfigSerde {
    fn from(value: RegistryConfig) -> Self {
        Self {
            hash: value.hash,
            kdf: value.kdf,
            verifying_keys: value.verifying_keys,
        }
    }
}

impl From<RegistryConfigSerde> for RegistryConfig {
    fn from(value: RegistryConfigSerde) -> Self {
        Self {
            hash: value.hash,
            kdf: value.kdf,
            verifying_keys: value.verifying_keys,
        }
    }
}

impl Serialize for RegistryConfig {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        tag::Accepted::<tag::Accepted<RegistryConfigSerde, TAG_RRR_REGISTRY>, TAG_SELF_DESCRIBED_CBOR>(tag::Accepted(self.clone().into()))
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RegistryConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        tag::Accepted::<tag::Accepted<RegistryConfigSerde, TAG_RRR_REGISTRY>, TAG_SELF_DESCRIBED_CBOR>::deserialize(deserializer)
            .map(|tag::Accepted(tag::Accepted(tagged))| tagged.into())
    }
}

impl RegistryConfig {
    pub async fn write(&self, write: impl AsyncWrite + Unpin + Send) -> Result<()> {
        let self_cloned = self.clone();

        encode_blocking(write, move |pipe| {
            coset::cbor::into_writer(&self_cloned, pipe).map_err(Error::CborSer)
        })
        .await
    }

    /// Reads a registry config from `read`, which may be read past the end of the config.
    pub async fn read(read: impl AsyncRead + Unpin + Send) -> Result<Self> {
        decode_blocking(read, |pipe| {
            coset::cbor::from_reader::<Self, _>(pipe).map_err(Error::CborDe)
        })
        .await
    }
}

#[derive(Debug, Eq)]
pub struct Registry<L: FileLock> {
    pub directory_path: PathBuf,
    pub config: RegistryConfig,
    /// A lock on the registry lock file, held for as long as the registry is open.
    /// Readers hold a shared lock, and writers an exclusive one, so that readers block writers.
    file_lock: L,
}

impl<L: FileLock> Registry<L> {
    pub const RELATIVE_PATH_CONFIG: &'static str = "registry.cbor";
    /// The lock file that synchronizes access to the registry. See [`crate::utils::fd_lock`].
    pub const RELATIVE_PATH_LOCK: &'static str = "registry.lock";
    pub const RELATIVE_PATH_RECORDS: &'static str = "records";

    async fn lock_registry_directory(directory_path: &Path) -> Result<L> {
        L::lock(Self::get_lock_path_from_registry_directory(directory_path)).await
    }

    async fn read_config_from_registry_directory(directory_path: &Path) -> Result<RegistryConfig> {
        let config_path = Self::get_config_path_from_registry_directory(directory_path);
        let config_file = File::open(config_path).await?;

        RegistryConfig::read(config_file).await
    }

    /// Replaces the lock with one of type `L2`, and reloads the config, which another writer
    /// may have changed while no lock was held.
    async fn relock<L2: FileLock>(self) -> Result<Registry<L2>> {
        let Self {
            directory_path,
            file_lock,
            config: _,
        } = self;

        drop(file_lock);

        let file_lock = Registry::<L2>::lock_registry_directory(&directory_path).await?;
        let config = Self::read_config_from_registry_directory(&directory_path).await?;

        Ok(Registry {
            directory_path,
            config,
            file_lock,
        })
    }

    pub fn get_config_path_from_registry_directory(directory_path: impl AsRef<Path>) -> PathBuf {
        directory_path.as_ref().join(Self::RELATIVE_PATH_CONFIG)
    }

    pub fn get_config_path(&self) -> PathBuf {
        Self::get_config_path_from_registry_directory(&self.directory_path)
    }

    pub fn get_lock_path_from_registry_directory(directory_path: impl AsRef<Path>) -> PathBuf {
        directory_path.as_ref().join(Self::RELATIVE_PATH_LOCK)
    }

    pub fn get_lock_path(&self) -> PathBuf {
        Self::get_lock_path_from_registry_directory(&self.directory_path)
    }

    pub fn get_records_directory_from_registry_directory(
        directory_path: impl AsRef<Path>,
    ) -> PathBuf {
        directory_path.as_ref().join(Self::RELATIVE_PATH_RECORDS)
    }

    pub fn get_records_directory(&self) -> PathBuf {
        Self::get_records_directory_from_registry_directory(&self.directory_path)
    }

    pub fn get_fragment_path(&self, file_name_bytes: &FragmentFileNameBytes) -> PathBuf {
        let mut path = self.get_records_directory();
        path.push(file_name_bytes.to_string());
        path
    }

    /// Loads the version `record_version` of the record at `hash_record_path`, or returns `None`
    /// if it is not found.
    ///
    /// Use [`LoadRecordOptions::default()`] unless the record was saved with non-default options.
    pub async fn load_record(
        &self,
        hash_record_path: &(impl HashRecordPath + Debug),
        record_version: RecordVersion,
        options: LoadRecordOptions,
    ) -> Result<Option<RecordReadVersionSuccess>> {
        Record::read_version(self, hash_record_path, record_version, options).await
    }

    /// Returns the versions of the record at `hash_record_path`, sorted from least to most
    /// recent.
    ///
    /// Use [`ListRecordVersionsOptions::default()`] unless the record was saved with non-default
    /// options.
    pub async fn list_record_versions(
        &self,
        hash_record_path: &(impl HashRecordPath + Debug),
        options: ListRecordVersionsOptions,
    ) -> Result<Vec<RecordListVersionsItem>> {
        Record::list_versions(self, hash_record_path, options).await
    }
}

impl<L: FileLock> PartialEq for Registry<L> {
    fn eq(&self, other: &Self) -> bool {
        self.directory_path == other.directory_path && self.config == other.config
    }
}

impl Registry<ReadLock> {
    #[instrument]
    pub async fn open(directory_path: PathBuf) -> Result<Self> {
        // Check that this is a registry, before creating a lock file in it.
        let file_lock = ReadLock::lock_if_exists(
            Self::get_lock_path_from_registry_directory(&directory_path),
            Self::get_config_path_from_registry_directory(&directory_path),
        )
        .await?;
        let config = Self::read_config_from_registry_directory(&directory_path).await?;

        Ok(Self {
            directory_path,
            config,
            file_lock,
        })
    }

    /// Acquires an exclusive lock on the registry.
    /// The config is reloaded, discarding any changes made to [`Self::config`].
    #[instrument]
    pub async fn lock_write(self) -> Result<Registry<WriteLock>> {
        self.relock().await
    }
}

impl Registry<WriteLock> {
    #[instrument]
    pub async fn create(
        directory_path: PathBuf,
        config: RegistryConfig,
        overwrite: bool,
    ) -> Result<Self> {
        tokio::fs::create_dir_all(&directory_path).await?;

        let file_lock = Self::lock_registry_directory(&directory_path).await?;
        let config_path = Self::get_config_path_from_registry_directory(&directory_path);

        if !overwrite && tokio::fs::try_exists(&config_path).await? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "registry config file already exists: {}",
                    config_path.display()
                ),
            )
            .into());
        }

        let mut registry = Self {
            directory_path,
            config,
            file_lock,
        };

        tokio::fs::create_dir_all(registry.get_records_directory()).await?;
        registry.save_config().await?;

        Ok(registry)
    }

    /// Atomically replaces the registry config file with one containing [`Self::config`].
    pub async fn save_config(&mut self) -> Result<()> {
        replace_file(self.get_config_path(), async |file| {
            self.config.write(file).await
        })
        .await
    }

    /// Saves `record` as the version `record_version` of the record at `hash_record_path`, and
    /// returns the collision index chosen to avoid file name collisions.
    ///
    /// If [`SaveRecordOptions::overwrite`] is `true`, any record already saved with this version,
    /// under any collision index up to [`SaveRecordOptions::max_collision_resolution_attempts`],
    /// is removed first. Fragments of other records, whose file names collide with this record's,
    /// are kept. Any other file found in place of one of the record's fragments is reported as an
    /// error.
    /// Overwriting a version that has already been published reuses its encryption keys, which
    /// reveals to readers holding both copies whether the contents changed; publish a new version
    /// instead. See [`RecordVersion`].
    ///
    /// If saving fails, the fragments created by this call are removed.
    pub async fn save_record(
        &mut self,
        hash_record_path: &(impl HashRecordPath + Debug),
        record: &Record,
        record_version: RecordVersion,
        options: SaveRecordOptions<'_>,
    ) -> Result<CollisionIndex> {
        record
            .write_version(self, hash_record_path, record_version, options)
            .await
    }

    /// Downgrades to a shared lock on the registry.
    /// The config is reloaded, discarding any unsaved changes made to [`Self::config`].
    #[instrument]
    pub async fn lock_read(self) -> Result<Registry<ReadLock>> {
        self.relock().await
    }
}
