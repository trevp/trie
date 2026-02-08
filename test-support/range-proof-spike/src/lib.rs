use hash256_std_hasher::Hash256StdHasher;
use hash_db::{HashDB, Hasher, EMPTY_PREFIX};
use memory_db::{MemoryDB, PrefixedKey};
use reference_trie::ReferenceNodeCodec;
use trie_db::{
	decode_compact, encode_compact, DBValue, Recorder, Trie, TrieDBBuilder, TrieDBMutBuilder,
	TrieHash, TrieLayout, TrieMut,
};

// ---------------------------------------------------------------------------
// Sha256Hasher
// ---------------------------------------------------------------------------

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Sha256Hasher;

impl Hasher for Sha256Hasher {
	type Out = [u8; 32];
	type StdHasher = Hash256StdHasher;
	const LENGTH: usize = 32;

	fn hash(x: &[u8]) -> Self::Out {
		use sha2::Digest;
		let mut hasher = sha2::Sha256::new();
		hasher.update(x);
		hasher.finalize().into()
	}
}

// ---------------------------------------------------------------------------
// Key
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key([u8; 8]);

impl std::fmt::Debug for Key {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "Key({})", self.to_id())
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
	InvalidLength,
}

impl std::fmt::Display for KeyError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			KeyError::InvalidLength => write!(f, "invalid key length (expected 8 bytes)"),
		}
	}
}

impl std::error::Error for KeyError {}

impl Key {
	pub const MIN: Key = Key([0x00; 8]);
	pub const MAX: Key = Key([0xFF; 8]);

	pub fn from_id(id: u64) -> Self {
		Key(id.to_be_bytes())
	}

	pub fn to_id(self) -> u64 {
		u64::from_be_bytes(self.0)
	}

	pub fn try_from_slice(bytes: &[u8]) -> Result<Self, KeyError> {
		let arr: [u8; 8] = bytes.try_into().map_err(|_| KeyError::InvalidLength)?;
		Ok(Key(arr))
	}

	pub fn as_bytes(&self) -> &[u8] {
		&self.0
	}
}

// ---------------------------------------------------------------------------
// ExplicitKeyLayout
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
pub struct ExplicitKeyLayout;

impl TrieLayout for ExplicitKeyLayout {
	const USE_EXTENSION: bool = true;
	const ALLOW_EMPTY: bool = false;
	const MAX_INLINE_VALUE: Option<u32> = None;
	type Hash = Sha256Hasher;
	type Codec = ReferenceNodeCodec<Sha256Hasher>;
}

// ---------------------------------------------------------------------------
// RangeProof
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RangeProof {
	pub encoded_nodes: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub enum RangeProofError {
	RootMismatch,
	TrieError(String),
	KeyError(KeyError),
}

impl std::fmt::Display for RangeProofError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			RangeProofError::RootMismatch => write!(f, "root hash mismatch"),
			RangeProofError::TrieError(e) => write!(f, "trie error: {}", e),
			RangeProofError::KeyError(e) => write!(f, "key error: {}", e),
		}
	}
}

impl std::error::Error for RangeProofError {}

// Type alias for the MemoryDB used with HashKey (for building partial tries from recorded nodes).
type HashKeyDB = MemoryDB<Sha256Hasher, memory_db::HashKey<Sha256Hasher>, DBValue>;
// Type alias for the MemoryDB used with PrefixedKey (for decode_compact).
type PrefixedKeyDB = MemoryDB<Sha256Hasher, PrefixedKey<Sha256Hasher>, DBValue>;

// ---------------------------------------------------------------------------
// generate_range_proof
// ---------------------------------------------------------------------------

pub fn generate_range_proof(
	db: &dyn hash_db::HashDBRef<Sha256Hasher, DBValue>,
	root: &TrieHash<ExplicitKeyLayout>,
	start: Option<&Key>,
	end: Option<&Key>,
) -> Result<(Vec<(Key, Vec<u8>)>, RangeProof), RangeProofError> {
	let resolved_start = start.copied().unwrap_or(Key::MIN);
	let resolved_end = end.copied().unwrap_or(Key::MAX);

	// Step 1-2: Record accessed nodes during range iteration.
	let mut recorder = Recorder::<ExplicitKeyLayout>::new();
	let items = {
		let trie = TrieDBBuilder::<ExplicitKeyLayout>::new(db, root)
			.with_recorder(&mut recorder)
			.build();

		let mut iter = trie.iter().map_err(|e| RangeProofError::TrieError(format!("{:?}", e)))?;
		iter.seek(resolved_start.as_bytes())
			.map_err(|e| RangeProofError::TrieError(format!("{:?}", e)))?;

		let mut items = Vec::new();
		loop {
			match iter.next() {
				Some(Ok((k, v))) => {
					if k.as_slice() > resolved_end.as_bytes() {
						// Past the end — boundary node recorded, stop.
						break;
					}
					let key =
						Key::try_from_slice(&k).map_err(|e| RangeProofError::KeyError(e))?;
					items.push((key, v));
				},
				Some(Err(e)) => return Err(RangeProofError::TrieError(format!("{:?}", e))),
				None => break,
			}
		}

		// Step 3: Advance one more step past end to capture boundary structure.
		// (already done in the loop above when we break on key > end)
		// If iterator ended at exactly the last key, advance once more:
		if items.last().map_or(false, |(k, _)| k.as_bytes() <= resolved_end.as_bytes()) {
			// The loop already tried to read one past, so this is covered.
		}

		items
	};

	// Step 4: Record start boundary path by looking up the start sentinel.
	{
		let trie = TrieDBBuilder::<ExplicitKeyLayout>::new(db, root)
			.with_recorder(&mut recorder)
			.build();
		let _ = trie.get(resolved_start.as_bytes());
	}

	// Step 5: Build partial trie from recorded nodes and encode compactly.
	let mut partial_db = HashKeyDB::default();
	for record in recorder.drain() {
		partial_db.insert(EMPTY_PREFIX, &record.data);
	}

	let compact_trie = {
		let trie = TrieDBBuilder::<ExplicitKeyLayout>::new(&partial_db, root).build();
		encode_compact::<ExplicitKeyLayout>(&trie)
			.map_err(|e| RangeProofError::TrieError(format!("{:?}", e)))?
	};

	Ok((items, RangeProof { encoded_nodes: compact_trie }))
}

// ---------------------------------------------------------------------------
// RangeProof::verify
// ---------------------------------------------------------------------------

impl RangeProof {
	pub fn verify(
		&self,
		expected_root: &TrieHash<ExplicitKeyLayout>,
		start: Option<&Key>,
		end: Option<&Key>,
	) -> Result<Vec<(Key, Vec<u8>)>, RangeProofError> {
		let resolved_start = start.copied().unwrap_or(Key::MIN);
		let resolved_end = end.copied().unwrap_or(Key::MAX);

		// Step 1: Decode compact proof into partial trie.
		let mut db = PrefixedKeyDB::default();
		let (reconstructed_root, _) =
			decode_compact::<ExplicitKeyLayout, _>(&mut db, &self.encoded_nodes)
				.map_err(|e| RangeProofError::TrieError(format!("{:?}", e)))?;

		// Step 2: Root hash check.
		if &reconstructed_root != expected_root {
			return Err(RangeProofError::RootMismatch);
		}

		// Step 3: Iterate [start, end] on partial trie.
		let trie = TrieDBBuilder::<ExplicitKeyLayout>::new(&db, &reconstructed_root).build();

		let mut iter = trie
			.iter()
			.map_err(|e| RangeProofError::TrieError(format!("{:?}", e)))?;
		iter.seek(resolved_start.as_bytes())
			.map_err(|e| RangeProofError::TrieError(format!("{:?}", e)))?;

		let mut items = Vec::new();
		loop {
			match iter.next() {
				Some(Ok((k, v))) => {
					if k.as_slice() > resolved_end.as_bytes() {
						break;
					}
					let key =
						Key::try_from_slice(&k).map_err(|e| RangeProofError::KeyError(e))?;
					// Step 4: Range containment check.
					if key < resolved_start || key > resolved_end {
						return Err(RangeProofError::TrieError(
							"key outside range".to_string(),
						));
					}
					items.push((key, v));
				},
				Some(Err(e)) => {
					// Missing node within or at boundary of range — proof incomplete.
					return Err(RangeProofError::TrieError(format!(
						"incomplete proof: {:?}",
						e
					)));
				},
				None => break,
			}
		}

		// Step 4: Verify sort order and no duplicates.
		for window in items.windows(2) {
			if window[0].0 >= window[1].0 {
				return Err(RangeProofError::TrieError(
					"items not in strictly ascending order".to_string(),
				));
			}
		}

		Ok(items)
	}
}

// ---------------------------------------------------------------------------
// Helper: build a test trie with N sequential keys
// ---------------------------------------------------------------------------

pub fn build_test_trie(
	n: u64,
) -> (HashKeyDB, TrieHash<ExplicitKeyLayout>) {
	let mut db = HashKeyDB::default();
	let mut root = Default::default();
	{
		let mut trie = TrieDBMutBuilder::<ExplicitKeyLayout>::new(&mut db, &mut root).build();
		for i in 1..=n {
			let key = Key::from_id(i);
			let value = format!("value-{}", i);
			trie.insert(key.as_bytes(), value.as_bytes()).unwrap();
		}
	}
	(db, root)
}

#[cfg(test)]
mod tests;
