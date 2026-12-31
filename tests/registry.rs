use coset::{AsCborValue, CborSerializable, CoseEncrypt0, TaggedCborSerializable};
use rrr::{
    cbor::{TAG_RRR_FRAGMENT, TAG_SELF_DESCRIBED_CBOR, Value},
    crypto::encryption::EncryptionAlgorithm,
    crypto::{
        kdf::KdfAlgorithm,
        password_hash::{PasswordHashAlgorithm, argon2::Argon2Params},
    },
    error::Error,
    record::{
        HashRecordPath, LoadRecordOptions, Record, RecordPath, RecordSplitting, SaveRecordOptions,
        segment::{
            CollisionIndex, FragmentKey, KdfUsageFragmentParameters, RecordParameters,
            RecordVersion, Segment, SegmentEncryption,
        },
    },
    registry::{
        ConfigParam, ConfigParamTrait, FileNameLengthInBytes, Registry, RegistryConfig,
        RegistryConfigHash, RegistryConfigKdf,
    },
    utils::{
        fd_lock::{ReadLock, WriteLock},
        fs::temporary_path,
        serde::BytesOrAscii,
    },
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

/// A config with cheap password hashing, and a random root salt of the given length.
fn config(record_salt_length_in_bytes: u64) -> RegistryConfig {
    config_with_file_name_length(
        record_salt_length_in_bytes,
        FileNameLengthInBytes::RECOMMENDED,
    )
}

fn config_with_file_name_length(
    record_salt_length_in_bytes: u64,
    file_name_length_in_bytes: u64,
) -> RegistryConfig {
    let mut argon2_params = Argon2Params::default();
    argon2_params.m_cost = 64;
    argon2_params.t_cost = 1;

    RegistryConfig {
        hash: RegistryConfigHash {
            algorithm: PasswordHashAlgorithm::Argon2(argon2_params),
            output_length_in_bytes: ConfigParam::try_from(32).unwrap(),
        },
        kdf: RegistryConfigKdf::builder()
            .with_algorithm(KdfAlgorithm::Hkdf(Default::default()))
            .with_record_salt_length_in_bytes(record_salt_length_in_bytes)
            .with_file_name_length_in_bytes(file_name_length_in_bytes)
            .build_with_random_root_salt(rand::rng())
            .unwrap(),
        verifying_keys: vec![],
    }
}

fn config_file_length(registry_path: &Path) -> u64 {
    std::fs::metadata(Registry::<ReadLock>::get_config_path_from_registry_directory(registry_path))
        .unwrap()
        .len()
}

#[test]
fn config_rejects_short_root_salts() {
    let build = |length: u64| {
        let root_salt = RegistryConfigKdf::generate_random_root_salt(rand::rng(), Some(length));

        RegistryConfigKdf::builder()
            .with_algorithm(KdfAlgorithm::Hkdf(Default::default()))
            .with_record_salt_length_in_bytes(24)
            .build(root_salt)
    };

    assert!(matches!(
        build(23),
        Err(Error::InvalidParameter(error)) if error.label == "root_salt"
    ));
    build(24).unwrap();
    build(25).unwrap();
}

#[tokio::test]
async fn lock_write_preserves_config() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let config = config(32);

    drop(
        Registry::create(registry_path.clone(), config.clone(), false)
            .await
            .unwrap(),
    );

    let registry = Registry::open(registry_path.clone()).await.unwrap();
    let registry = registry.lock_write().await.unwrap();
    drop(registry);

    let registry = Registry::open(registry_path.clone()).await.unwrap();
    assert_eq!(registry.config, config);
}

#[tokio::test]
async fn save_config_replaces_previous_config() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let mut registry = Registry::create(registry_path.clone(), config(64), false)
        .await
        .unwrap();
    let initial_length = config_file_length(&registry_path);

    // Save a shorter config twice, through the same lock, so that a stale config or trailing bytes
    // would be noticed.
    let shorter_config = config(16);
    registry.config = shorter_config.clone();
    registry.save_config().await.unwrap();
    registry.save_config().await.unwrap();

    let shorter_length = config_file_length(&registry_path);
    assert!(shorter_length < initial_length);

    // Also save a config after re-acquiring the write lock.
    let registry = registry.lock_read().await.unwrap();
    let mut registry = registry.lock_write().await.unwrap();
    let final_config = config(16);
    registry.config = final_config.clone();
    registry.save_config().await.unwrap();
    drop(registry);

    assert_eq!(config_file_length(&registry_path), shorter_length);
    let registry = Registry::open(registry_path.clone()).await.unwrap();
    assert_eq!(registry.config, final_config);
    assert!(
        !temporary_path(
            Registry::<ReadLock>::get_config_path_from_registry_directory(&registry_path)
        )
        .unwrap()
        .exists()
    );
}

#[tokio::test]
async fn create_fails_if_registry_exists() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let original_config = config(32);

    drop(
        Registry::create(registry_path.clone(), original_config.clone(), false)
            .await
            .unwrap(),
    );

    let result = Registry::create(registry_path.clone(), config(48), false).await;
    assert!(
        matches!(&result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists),
        "{result:?}"
    );
    let registry = Registry::open(registry_path.clone()).await.unwrap();
    assert_eq!(registry.config, original_config);
}

#[tokio::test]
async fn readers_block_writers() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();

    drop(
        Registry::create(registry_path.clone(), config(32), false)
            .await
            .unwrap(),
    );

    let reader = Registry::open(registry_path.clone()).await.unwrap();
    let writer = tokio::spawn({
        let registry_path = registry_path.clone();
        async move {
            Registry::open(registry_path)
                .await
                .unwrap()
                .lock_write()
                .await
                .unwrap()
        }
    });

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !writer.is_finished(),
        "the writer did not wait for the reader"
    );

    drop(reader);
    tokio::time::timeout(Duration::from_secs(10), writer)
        .await
        .expect("the writer did not acquire the lock after the reader released it")
        .unwrap();
}

#[tokio::test]
async fn open_recreates_missing_lock_file() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let config = config(32);

    drop(
        Registry::create(registry_path.clone(), config.clone(), false)
            .await
            .unwrap(),
    );

    // Registries created before the lock file was introduced do not have one.
    let lock_path = Registry::<ReadLock>::get_lock_path_from_registry_directory(&registry_path);
    std::fs::remove_file(&lock_path).unwrap();

    let registry = Registry::open(registry_path.clone()).await.unwrap();
    assert_eq!(registry.config, config);
    assert!(lock_path.exists());
}

#[tokio::test]
async fn open_creates_no_lock_file_outside_registry() {
    let directory = tempfile::tempdir().unwrap();
    let directory_path = directory.path().to_path_buf();

    let result = Registry::open(directory_path.clone()).await;
    assert!(
        matches!(&result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound),
        "{result:?}"
    );
    assert_eq!(std::fs::read_dir(&directory_path).unwrap().count(), 0);
}

#[tokio::test]
async fn save_config_removes_temporary_file_on_failure() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let mut registry = Registry::create(registry_path.clone(), config(32), false)
        .await
        .unwrap();

    // Make replacing the config file fail, by putting a directory in its place.
    let config_path = Registry::<ReadLock>::get_config_path_from_registry_directory(&registry_path);
    std::fs::remove_file(&config_path).unwrap();
    std::fs::create_dir(&config_path).unwrap();

    registry.save_config().await.unwrap_err();

    assert!(
        !temporary_path(
            Registry::<ReadLock>::get_config_path_from_registry_directory(&registry_path)
        )
        .unwrap()
        .exists()
    );
}

fn record(data: &[u8]) -> Record {
    Record {
        metadata: Default::default(),
        data: BytesOrAscii(data.to_vec()),
    }
}

fn encryptions() -> [Option<SegmentEncryption>; 2] {
    [
        None,
        Some(SegmentEncryption {
            algorithm: EncryptionAlgorithm::Aes256GcmSiv,
            padding_to_bytes: 1024,
        }),
    ]
}

fn fragment_count(registry_path: &Path) -> usize {
    std::fs::read_dir(
        Registry::<ReadLock>::get_records_directory_from_registry_directory(registry_path),
    )
    .unwrap()
    .count()
}

async fn save(
    registry: &mut Registry<WriteLock>,
    data: &[u8],
    max_collision_resolution_attempts: u64,
    splitting: RecordSplitting<'_>,
    encryption: Option<&SegmentEncryption>,
    overwrite: bool,
) -> rrr::error::Result<CollisionIndex> {
    registry
        .save_record(
            &RecordPath::default(),
            &record(data),
            RecordVersion(0),
            SaveRecordOptions {
                splitting,
                max_collision_resolution_attempts,
                overwrite,
                ..SaveRecordOptions::new(&[], encryption)
            },
        )
        .await
}

async fn load(registry: &Registry<WriteLock>, max_collision_resolution_attempts: u64) -> Vec<u8> {
    registry
        .load_record(
            &RecordPath::default(),
            RecordVersion(0),
            LoadRecordOptions {
                max_collision_resolution_attempts,
            },
        )
        .await
        .unwrap()
        .unwrap()
        .record
        .data
        .0
        .clone()
}

#[tokio::test]
async fn save_record_overwrites_same_version() {
    for encryption in encryptions() {
        let registry_dir = tempfile::tempdir().unwrap();
        let registry_path = registry_dir.path().to_path_buf();
        let mut registry = Registry::create(registry_path.clone(), config(32), false)
            .await
            .unwrap();

        // The previous record has more segments than the new one, all of which must be removed.
        let collision_index = save(
            &mut registry,
            b"previous record",
            0,
            RecordSplitting::AtDataOffsets(&[4, 8]),
            encryption.as_ref(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(collision_index, CollisionIndex(0));
        assert_eq!(fragment_count(&registry_path), 3);

        let collision_index = save(
            &mut registry,
            b"new record",
            0,
            RecordSplitting::AtDataOffsets(&[]),
            encryption.as_ref(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(collision_index, CollisionIndex(0));
        assert_eq!(load(&registry, 0).await, b"new record");
        assert_eq!(fragment_count(&registry_path), 1);
    }
}

#[tokio::test]
async fn save_record_without_overwrite_keeps_existing_record() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let mut registry = Registry::create(registry_path.clone(), config(32), false)
        .await
        .unwrap();

    save(
        &mut registry,
        b"previous record",
        0,
        RecordSplitting::AtDataOffsets(&[]),
        None,
        false,
    )
    .await
    .unwrap();
    let result = save(
        &mut registry,
        b"new record",
        0,
        RecordSplitting::AtDataOffsets(&[]),
        None,
        false,
    )
    .await;

    assert!(
        matches!(result, Err(Error::CollisionResolutionFailed)),
        "{result:?}"
    );
    assert_eq!(load(&registry, 0).await, b"previous record");
}

/// Returns the contents of the only fragment of a record, saved in a separate registry.
async fn fragment_of_another_record(encryption: Option<&SegmentEncryption>) -> Vec<u8> {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let mut registry = Registry::create(registry_path.clone(), config(32), false)
        .await
        .unwrap();

    save(
        &mut registry,
        b"another record",
        0,
        RecordSplitting::AtDataOffsets(&[]),
        encryption,
        false,
    )
    .await
    .unwrap();

    let records_path =
        Registry::<ReadLock>::get_records_directory_from_registry_directory(&registry_path);
    let mut fragment_paths = std::fs::read_dir(records_path).unwrap();
    let fragment_path = fragment_paths.next().unwrap().unwrap().path();
    assert!(fragment_paths.next().is_none());
    std::fs::read(fragment_path).unwrap()
}

/// Returns the key and path of the record's first fragment with collision index 0.
async fn first_fragment(registry: &Registry<WriteLock>) -> (FragmentKey, PathBuf) {
    fragment(registry, 0).await
}

/// Returns the key and path of the record's fragment with collision index 0 and the given segment
/// index.
async fn fragment(registry: &Registry<WriteLock>, segment_index: u64) -> (FragmentKey, PathBuf) {
    let fragment_key = FragmentKey {
        hashed_record_key: RecordPath::default()
            .hash_record_path(registry)
            .await
            .unwrap(),
        fragment_parameters: KdfUsageFragmentParameters {
            record_parameters: RecordParameters {
                version: RecordVersion(0),
                collision_index: CollisionIndex(0),
            },
            segment_index: segment_index.into(),
        },
    };
    let fragment_path = registry.get_fragment_path(
        &fragment_key
            .derive_file_name(&registry.config.kdf)
            .await
            .unwrap(),
    );

    (fragment_key, fragment_path)
}

#[tokio::test]
async fn save_record_overwrite_keeps_colliding_fragments_of_other_records() {
    for encryption in encryptions() {
        let colliding_file = fragment_of_another_record(encryption.as_ref()).await;
        let registry_dir = tempfile::tempdir().unwrap();
        let registry_path = registry_dir.path().to_path_buf();
        let mut registry = Registry::create(registry_path.clone(), config(32), false)
            .await
            .unwrap();

        let (fragment_key, colliding_path) = first_fragment(&registry).await;
        std::fs::write(&colliding_path, &colliding_file).unwrap();

        // Make sure that both ways of telling fragments of other records apart are covered.
        let error = Segment::read_fragment(&registry, &fragment_key)
            .await
            .unwrap_err();
        match &encryption {
            None => assert!(matches!(error, Error::FileTagMismatch), "{error:?}"),
            Some(_) => assert!(matches!(error, Error::Cipher(_)), "{error:?}"),
        }

        // The previous record ends up under collision index 1, and so must the new one.
        for data in [&b"previous record"[..], b"new record"] {
            let collision_index = save(
                &mut registry,
                data,
                1,
                RecordSplitting::AtDataOffsets(&[]),
                encryption.as_ref(),
                true,
            )
            .await
            .unwrap();
            assert_eq!(collision_index, CollisionIndex(1));
            assert_eq!(load(&registry, 1).await, data);
            assert_eq!(std::fs::read(&colliding_path).unwrap(), colliding_file);
            assert_eq!(fragment_count(&registry_path), 2);
        }
    }
}

#[tokio::test]
async fn save_record_overwrite_fails_on_invalid_fragment() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let mut registry = Registry::create(registry_path.clone(), config(32), false)
        .await
        .unwrap();

    let (_, invalid_path) = first_fragment(&registry).await;
    std::fs::write(&invalid_path, b"not a fragment").unwrap();

    let result = save(
        &mut registry,
        b"new record",
        1,
        RecordSplitting::AtDataOffsets(&[]),
        None,
        true,
    )
    .await;

    assert!(matches!(result, Err(Error::Coset(_))), "{result:?}");
    assert_eq!(std::fs::read(&invalid_path).unwrap(), b"not a fragment");
    assert_eq!(fragment_count(&registry_path), 1);
}

#[tokio::test]
async fn save_record_rejects_oversized_segments_before_writing() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let mut registry = Registry::create(registry_path.clone(), config(32), false)
        .await
        .unwrap();
    let data = [b'x'; 1000];
    let encryption = |padding_to_bytes| SegmentEncryption {
        algorithm: EncryptionAlgorithm::Aes256GcmSiv,
        padding_to_bytes,
    };

    save(
        &mut registry,
        b"previous record",
        0,
        RecordSplitting::AtDataOffsets(&[]),
        Some(&encryption(256)),
        false,
    )
    .await
    .unwrap();

    // The first segment fits, but the second one does not. Nothing may be written, and the
    // previous record may not be removed.
    let result = save(
        &mut registry,
        &data,
        0,
        RecordSplitting::AtDataOffsets(&[10]),
        Some(&encryption(256)),
        true,
    )
    .await;

    assert!(
        matches!(result, Err(Error::SegmentTooLarge { .. })),
        "{result:?}"
    );
    assert_eq!(fragment_count(&registry_path), 1);
    assert_eq!(load(&registry, 0).await, b"previous record");

    let collision_index = save(
        &mut registry,
        &data,
        0,
        RecordSplitting::AtDataOffsets(&[10]),
        Some(&encryption(2048)),
        true,
    )
    .await
    .unwrap();
    assert_eq!(collision_index, CollisionIndex(0));
    assert_eq!(load(&registry, 0).await, data);
}

/// Creates a link at `link` to a path that does not exist.
#[cfg(unix)]
fn create_dangling_link(link: &Path) {
    std::os::unix::fs::symlink(link.with_extension("missing"), link).unwrap();
}

/// Creates a link at `link` to a path that does not exist.
///
/// This is a directory junction, because creating symbolic links requires a privilege on Windows.
#[cfg(windows)]
fn create_dangling_link(link: &Path) {
    let output = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(link.with_extension("missing"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn remove_dangling_link(link: &Path) {
    #[cfg(unix)]
    std::fs::remove_file(link).unwrap();
    // Junctions are removed like directories.
    #[cfg(windows)]
    std::fs::remove_dir(link).unwrap();
}

#[tokio::test]
async fn save_record_failure_leaves_no_fragments() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let mut registry = Registry::create(registry_path.clone(), config(32), false)
        .await
        .unwrap();

    // A dangling link does not count as a collision, but the second fragment cannot be created in
    // its place. The first fragment is written before that turns out.
    let (_, second_fragment_path) = fragment(&registry, 1).await;
    create_dangling_link(&second_fragment_path);

    let result = save(
        &mut registry,
        b"new record",
        0,
        RecordSplitting::AtDataOffsets(&[3]),
        None,
        false,
    )
    .await;

    assert!(matches!(result, Err(Error::Io(_))), "{result:?}");
    // Only the link is left.
    assert_eq!(fragment_count(&registry_path), 1);
    assert!(!first_fragment(&registry).await.1.exists());

    remove_dangling_link(&second_fragment_path);

    // The save can be retried without any further collision indices.
    let collision_index = save(
        &mut registry,
        b"new record",
        0,
        RecordSplitting::AtDataOffsets(&[3]),
        None,
        false,
    )
    .await
    .unwrap();
    assert_eq!(collision_index, CollisionIndex(0));
    assert_eq!(load(&registry, 0).await, b"new record");
}

/// Returns the sizes of the segments that the record at the root of the registry was saved in.
async fn segment_sizes(registry: &Registry<WriteLock>) -> Vec<usize> {
    registry
        .load_record(
            &RecordPath::default(),
            RecordVersion(0),
            LoadRecordOptions::default(),
        )
        .await
        .unwrap()
        .unwrap()
        .segments
        .iter()
        .map(|segment| segment.segment_bytes)
        .collect()
}

/// Returns the length of the serialized record, and the offset of its data within it.
fn serialized_record_layout(data: &[u8]) -> (usize, usize) {
    let mut serialized = Vec::new();
    coset::cbor::into_writer(&record(data), &mut serialized).unwrap();
    assert!(serialized.ends_with(data));
    (serialized.len(), serialized.len() - data.len())
}

#[tokio::test]
async fn save_record_splits_at_data_offsets() {
    let data = b"0123456789";
    let (_, data_start) = serialized_record_layout(data);
    let cases: [(&[usize], Vec<usize>); 4] = [
        (&[], vec![data_start + 10]),
        (&[3, 7], vec![data_start + 3, 4, 3]),
        // Empty segments are allowed.
        (&[0, 10], vec![data_start, 10, 0]),
        (&[5, 5], vec![data_start + 5, 0, 5]),
    ];

    for encryption in encryptions() {
        for (data_offsets, expected_segment_sizes) in &cases {
            let registry_dir = tempfile::tempdir().unwrap();
            let registry_path = registry_dir.path().to_path_buf();
            let mut registry = Registry::create(registry_path.clone(), config(32), false)
                .await
                .unwrap();

            save(
                &mut registry,
                data,
                0,
                RecordSplitting::AtDataOffsets(data_offsets),
                encryption.as_ref(),
                false,
            )
            .await
            .unwrap();

            assert_eq!(&segment_sizes(&registry).await, expected_segment_sizes);
            assert_eq!(load(&registry, 0).await, data);
            assert_eq!(fragment_count(&registry_path), expected_segment_sizes.len());
        }
    }
}

#[tokio::test]
async fn save_record_rejects_invalid_data_offsets() {
    let cases: [(&[usize], &str); 5] = [
        (&[5, 3], "must be non-decreasing, but 5 is followed by 3"),
        (&[2, 7, 6], "must be non-decreasing, but 7 is followed by 6"),
        // The last offset is within the data, even though a previous one is not.
        (&[11, 3], "must be non-decreasing, but 11 is followed by 3"),
        (&[11], "11 exceeds the data length of 10"),
        (&[3, 11], "11 exceeds the data length of 10"),
    ];

    for (data_offsets, expected_message) in cases {
        let registry_dir = tempfile::tempdir().unwrap();
        let registry_path = registry_dir.path().to_path_buf();
        let mut registry = Registry::create(registry_path.clone(), config(32), false)
            .await
            .unwrap();

        save(
            &mut registry,
            b"previous record",
            0,
            RecordSplitting::AtDataOffsets(&[]),
            None,
            false,
        )
        .await
        .unwrap();

        // The previous record may not be removed.
        let result = save(
            &mut registry,
            b"0123456789",
            0,
            RecordSplitting::AtDataOffsets(data_offsets),
            None,
            true,
        )
        .await;

        assert!(
            matches!(
                &result,
                Err(Error::InvalidParameter(error))
                    if error.label == "splitting"
                        && error.source.to_string().contains(expected_message)
            ),
            "{data_offsets:?}: {result:?}"
        );
        assert_eq!(load(&registry, 0).await, b"previous record");
        assert_eq!(fragment_count(&registry_path), 1);
    }
}

#[tokio::test]
async fn save_record_fill_splits_encrypted_records_to_fit_padding() {
    for padding_to_bytes in [256, 1024] {
        let encryption = SegmentEncryption {
            algorithm: EncryptionAlgorithm::Aes256GcmSiv,
            padding_to_bytes,
        };

        for data_length in [0, 1, 200, 1000, 5000, 70_000] {
            let registry_dir = tempfile::tempdir().unwrap();
            let registry_path = registry_dir.path().to_path_buf();
            let mut registry = Registry::create(registry_path.clone(), config(32), false)
                .await
                .unwrap();
            let data = (0..data_length).map(|i| i as u8).collect::<Vec<_>>();

            save(
                &mut registry,
                &data,
                0,
                RecordSplitting::Fill,
                Some(&encryption),
                false,
            )
            .await
            .unwrap();

            assert_eq!(load(&registry, 0).await, data);

            let segment_sizes = segment_sizes(&registry).await;
            let (serialized_length, _) = serialized_record_layout(&data);
            assert_eq!(segment_sizes.iter().sum::<usize>(), serialized_length);
            assert!(
                segment_sizes.iter().all(|&size| size > 0),
                "{segment_sizes:?}"
            );
            assert_eq!(fragment_count(&registry_path), segment_sizes.len());

            // All fragments are padded to the same length.
            let records_path =
                Registry::<ReadLock>::get_records_directory_from_registry_directory(&registry_path);
            let fragment_lengths = std::fs::read_dir(records_path)
                .unwrap()
                .map(|entry| entry.unwrap().metadata().unwrap().len())
                .collect::<Vec<_>>();
            assert!(
                fragment_lengths.windows(2).all(|pair| pair[0] == pair[1]),
                "{fragment_lengths:?}"
            );
        }
    }
}

#[tokio::test]
async fn save_record_resolves_collisions_between_segments_of_the_same_record() {
    let encryption = SegmentEncryption {
        algorithm: EncryptionAlgorithm::Aes256GcmSiv,
        padding_to_bytes: 256,
    };
    // Split into about 17 segments. With only 256 possible file names, about 4 in 10 collision
    // indices make some of the segments collide with each other.
    let data = [b'x'; 3500];
    let max_collision_resolution_attempts = 100;

    for overwrite in [false, true] {
        let mut collisions_resolved = 0;

        for _ in 0..20 {
            let registry_dir = tempfile::tempdir().unwrap();
            let registry_path = registry_dir.path().to_path_buf();
            let mut registry = Registry::create(
                registry_path.clone(),
                config_with_file_name_length(32, 1),
                false,
            )
            .await
            .unwrap();

            let collision_index = save(
                &mut registry,
                &data,
                max_collision_resolution_attempts,
                RecordSplitting::Fill,
                Some(&encryption),
                overwrite,
            )
            .await
            .unwrap();
            // The registry is otherwise empty, so these are the only collisions possible.
            collisions_resolved += *collision_index;

            assert_eq!(
                load(&registry, max_collision_resolution_attempts).await,
                data
            );
        }

        assert!(collisions_resolved > 0);
    }
}

#[tokio::test]
async fn save_record_fill_saves_unencrypted_records_as_single_segment() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let mut registry = Registry::create(registry_path.clone(), config(32), false)
        .await
        .unwrap();
    let data = vec![b'x'; 70_000];

    save(&mut registry, &data, 0, RecordSplitting::Fill, None, false)
        .await
        .unwrap();

    assert_eq!(load(&registry, 0).await, data);
    assert_eq!(fragment_count(&registry_path), 1);
}

/// Splits an unsigned, encrypted fragment file into its COSE_Encrypt0 structure.
fn decode_unsigned_encrypted_fragment(bytes: &[u8]) -> CoseEncrypt0 {
    let mut value = Value::from_slice(bytes).unwrap();

    for expected_tag in [TAG_SELF_DESCRIBED_CBOR, TAG_RRR_FRAGMENT, CoseEncrypt0::TAG] {
        let Value::Tag(tag, inner) = value else {
            panic!("expected the CBOR tag {expected_tag}, found {value:?}");
        };
        assert_eq!(tag, expected_tag);
        value = *inner;
    }

    CoseEncrypt0::from_cbor_value(value).unwrap()
}

/// Inverse of [`decode_unsigned_encrypted_fragment`].
fn encode_unsigned_encrypted_fragment(encrypted: CoseEncrypt0) -> Vec<u8> {
    let mut value = encrypted.to_cbor_value().unwrap();

    for tag in [CoseEncrypt0::TAG, TAG_RRR_FRAGMENT, TAG_SELF_DESCRIBED_CBOR] {
        value = Value::Tag(tag, Box::new(value));
    }

    value.to_vec().unwrap()
}

#[tokio::test]
async fn fragments_are_encrypted_with_aes_256_gcm_siv() {
    let registry_dir = tempfile::tempdir().unwrap();
    let registry_path = registry_dir.path().to_path_buf();
    let mut registry = Registry::create(registry_path.clone(), config(32), false)
        .await
        .unwrap();
    let encryption = SegmentEncryption {
        algorithm: EncryptionAlgorithm::Aes256GcmSiv,
        padding_to_bytes: 1024,
    };

    save(
        &mut registry,
        b"data",
        0,
        RecordSplitting::AtDataOffsets(&[]),
        Some(&encryption),
        false,
    )
    .await
    .unwrap();
    assert_eq!(load(&registry, 0).await, b"data");

    // AES-GCM-SIV has no registered COSE algorithm identifier, so a private-use value is written.
    let (fragment_key, fragment_path) = first_fragment(&registry).await;
    let mut encrypted = decode_unsigned_encrypted_fragment(&std::fs::read(&fragment_path).unwrap());
    assert_eq!(
        encrypted.protected.header.alg,
        Some(coset::Algorithm::PrivateUse(-69173)),
    );

    // Fragments labelled as AES-GCM, as written by earlier versions of rrr, are rejected.
    let aes_gcm = coset::Algorithm::Assigned(coset::iana::Algorithm::A256GCM);
    encrypted.protected.header.alg = Some(aes_gcm.clone());
    encrypted.protected.original_data = None;
    std::fs::write(
        &fragment_path,
        encode_unsigned_encrypted_fragment(encrypted),
    )
    .unwrap();

    let error = Segment::read_fragment(&registry, &fragment_key)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::UnrecognizedEncryptionAlgorithm { alg: Some(alg) } if *alg == aes_gcm),
        "{error:?}"
    );
}
