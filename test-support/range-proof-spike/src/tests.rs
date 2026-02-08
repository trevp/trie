use super::*;
use std::time::Instant;

// =========================================================================
// T1: Round-trip verification (N=100)
// =========================================================================

#[test]
fn t1_round_trip_n100() {
	let n = 100u64;
	let (db, root) = build_test_trie(n);

	// Full tree range
	let (items, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(1)), Some(&Key::from_id(n))).unwrap();
	assert_eq!(items.len(), n as usize);

	let verified = proof.verify(&root, Some(&Key::from_id(1)), Some(&Key::from_id(n))).unwrap();
	assert_eq!(verified.len(), n as usize);
	assert_eq!(items, verified);

	// Verify values are correct
	for (key, value) in &verified {
		let expected = format!("value-{}", key.to_id());
		assert_eq!(value, expected.as_bytes(), "wrong value for key {}", key.to_id());
	}
}

#[test]
fn t1_round_trip_subranges() {
	let n = 100u64;
	let (db, root) = build_test_trie(n);

	// Middle range [25, 75]
	let (items, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(25)), Some(&Key::from_id(75)))
			.unwrap();
	assert_eq!(items.len(), 51); // 25..=75 inclusive
	let verified =
		proof.verify(&root, Some(&Key::from_id(25)), Some(&Key::from_id(75))).unwrap();
	assert_eq!(verified, items);

	// Left edge [1, 10]
	let (items, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(1)), Some(&Key::from_id(10))).unwrap();
	assert_eq!(items.len(), 10);
	let verified =
		proof.verify(&root, Some(&Key::from_id(1)), Some(&Key::from_id(10))).unwrap();
	assert_eq!(verified, items);

	// Right edge [91, 100]
	let (items, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(91)), Some(&Key::from_id(100)))
			.unwrap();
	assert_eq!(items.len(), 10);
	let verified =
		proof.verify(&root, Some(&Key::from_id(91)), Some(&Key::from_id(100))).unwrap();
	assert_eq!(verified, items);

	// Single key [50, 50]
	let (items, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(50)), Some(&Key::from_id(50)))
			.unwrap();
	assert_eq!(items.len(), 1);
	let verified =
		proof.verify(&root, Some(&Key::from_id(50)), Some(&Key::from_id(50))).unwrap();
	assert_eq!(verified, items);
}

// =========================================================================
// T3: Soundness — tampered leaf value in encoded nodes
// =========================================================================

#[test]
fn t3_tampered_value_in_encoded_nodes() {
	let n = 100u64;
	let (db, root) = build_test_trie(n);

	let (_, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(1)), Some(&Key::from_id(n))).unwrap();

	// Tamper: flip a byte in a node near the middle of the encoded list.
	// Leaf nodes are typically near the end of the pre-order traversal.
	let mut tampered = proof.encoded_nodes.clone();
	let target_idx = tampered.len() / 2;
	if let Some(byte) = tampered[target_idx].last_mut() {
		*byte ^= 0xFF;
	}

	let tampered_proof = RangeProof { encoded_nodes: tampered };
	let result =
		tampered_proof.verify(&root, Some(&Key::from_id(1)), Some(&Key::from_id(n)));
	assert!(result.is_err(), "T3 FAILED: tampered value was not detected");
	eprintln!("T3 PASS: tampered value detected. Error: {}", result.unwrap_err());
}

// =========================================================================
// T21: Missing interior branch node (structural completeness)
// =========================================================================

#[test]
fn t21_missing_interior_branch_node() {
	let n = 1000u64;
	let (db, root) = build_test_trie(n);

	let (original_items, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(1)), Some(&Key::from_id(n))).unwrap();
	assert_eq!(original_items.len(), n as usize);

	// The compact encoding is a pre-order traversal. The first node is the root.
	// Interior branch nodes are typically in the first portion of the list.
	// Try removing a node that is not the root (index 0) and not a leaf (near the end).
	// We'll try several interior positions to find a branch node.
	let mut found_failure = false;
	let total_nodes = proof.encoded_nodes.len();

	// Try removing nodes at various interior positions
	for remove_idx in [1, 2, 3, total_nodes / 4, total_nodes / 3] {
		if remove_idx >= total_nodes {
			continue;
		}

		let mut tampered = proof.encoded_nodes.clone();
		tampered.remove(remove_idx);

		let tampered_proof = RangeProof { encoded_nodes: tampered };
		let result =
			tampered_proof.verify(&root, Some(&Key::from_id(1)), Some(&Key::from_id(n)));

		match result {
			Err(e) => {
				eprintln!(
					"T21 detected missing node at index {} (of {}): {}",
					remove_idx, total_nodes, e
				);
				found_failure = true;
				break;
			},
			Ok(items) => {
				if items.len() < original_items.len() {
					eprintln!(
						"T21 CRITICAL: Removing node at index {} caused SILENT KEY OMISSION \
						 ({} keys vs {} expected). STRUCTURAL COMPLETENESS BROKEN.",
						remove_idx,
						items.len(),
						original_items.len()
					);
					panic!(
						"T21 FATAL: structural completeness assumption is broken — \
						 missing interior branch caused silent key omission"
					);
				} else {
					eprintln!(
						"T21: Removing node at index {} did not cause failure (might not be a \
						 branch node), trying next...",
						remove_idx
					);
				}
			},
		}
	}

	assert!(
		found_failure,
		"T21 FAILED: could not find an interior branch node whose removal causes a failure"
	);
}

// =========================================================================
// T22: Missing interior branch at range boundary
// =========================================================================

#[test]
fn t22_missing_boundary_branch_node() {
	let n = 1000u64;
	let (db, root) = build_test_trie(n);

	let (original_items, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(400)), Some(&Key::from_id(600)))
			.unwrap();
	assert_eq!(original_items.len(), 201); // 400..=600

	let total_nodes = proof.encoded_nodes.len();
	let mut found_failure = false;

	// Try removing various interior nodes (not the root at index 0)
	for remove_idx in 1..total_nodes.min(10) {
		let mut tampered = proof.encoded_nodes.clone();
		tampered.remove(remove_idx);

		let tampered_proof = RangeProof { encoded_nodes: tampered };
		let result =
			tampered_proof.verify(&root, Some(&Key::from_id(400)), Some(&Key::from_id(600)));

		match result {
			Err(e) => {
				eprintln!(
					"T22 detected missing boundary node at index {} (of {}): {}",
					remove_idx, total_nodes, e
				);
				found_failure = true;
				break;
			},
			Ok(items) => {
				if items.len() < original_items.len() {
					panic!(
						"T22 FATAL: removing node at index {} caused silent omission \
						 ({} vs {} keys)",
						remove_idx,
						items.len(),
						original_items.len()
					);
				}
				eprintln!(
					"T22: Removing node at index {} did not cause detectable failure, trying next...",
					remove_idx
				);
			},
		}
	}

	assert!(
		found_failure,
		"T22 FAILED: could not cause a boundary failure by removing an interior node"
	);
}

// =========================================================================
// T23: Value substitution through encode/decode (value authenticity)
// =========================================================================

#[test]
fn t23_value_substitution_through_decode_reencode() {
	use hash_db::{HashDB, HashDBRef};

	// Use larger values (>= 32 bytes) so leaf nodes are hash-referenced
	// rather than inlined in parent branches.
	let n = 100u64;
	let mut db = HashKeyDB::default();
	let mut root = Default::default();
	{
		let mut trie =
			TrieDBMutBuilder::<ExplicitKeyLayout>::new(&mut db, &mut root).build();
		for i in 1..=n {
			let key = Key::from_id(i);
			// 64-byte values ensure leaf nodes exceed the 32-byte inline threshold.
			let value = format!("value-{:0>60}", i);
			trie.insert(key.as_bytes(), value.as_bytes()).unwrap();
		}
	}

	let (_, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(1)), Some(&Key::from_id(n))).unwrap();

	// Decode the compact proof into a HashKey-based MemoryDB.
	let mut partial_db = HashKeyDB::default();
	let (decoded_root, _) =
		decode_compact::<ExplicitKeyLayout, _>(&mut partial_db, &proof.encoded_nodes).unwrap();
	assert_eq!(decoded_root, root);

	// Find all node hashes in the partial DB.
	let all_keys: Vec<[u8; 32]> = partial_db
		.keys()
		.into_iter()
		.filter(|(_, rc)| *rc > 0)
		.map(|(k, _)| k)
		.collect();
	eprintln!("T23: partial DB has {} hash-referenced nodes", all_keys.len());

	// Find a non-root node and tamper with its data.
	// We skip the root since modifying it would be caught trivially.
	let mut tampered = false;
	for key in &all_keys {
		if key == &root {
			continue;
		}
		if let Some(data) = HashDBRef::get(&partial_db, key, EMPTY_PREFIX) {
			let mut tampered_data = data;
			if tampered_data.len() > 1 {
				// Modify a byte in the encoded node data.
				// The tampered data sits at the original hash key, so TrieDB
				// follows parent → child hash reference and finds modified data.
				let last = tampered_data.len() - 1;
				tampered_data[last] ^= 0xFF;
				HashDB::remove(&mut partial_db, key, EMPTY_PREFIX);
				HashDB::emplace(&mut partial_db, *key, EMPTY_PREFIX, tampered_data);
				tampered = true;
				eprintln!("T23: Tampered node at hash {:02x}{:02x}...", key[0], key[1]);
				break;
			}
		}
	}
	assert!(tampered, "T23: could not find a node to tamper with");

	// Re-encode the tampered partial trie using the original root.
	let tampered_compact = {
		let trie = TrieDBBuilder::<ExplicitKeyLayout>::new(&partial_db, &root).build();
		encode_compact::<ExplicitKeyLayout>(&trie).unwrap()
	};

	// Verify the tampered proof against the ORIGINAL root.
	let tampered_proof = RangeProof { encoded_nodes: tampered_compact };
	let result =
		tampered_proof.verify(&root, Some(&Key::from_id(1)), Some(&Key::from_id(n)));

	assert!(
		result.is_err(),
		"T23 FAILED: value substitution was not detected. \
		 Value binding through root hash verification does NOT hold."
	);
	eprintln!("T23 PASS: value substitution detected. Error: {}", result.unwrap_err());
}

// =========================================================================
// T16/T17: Proof size and verification time (N=1000)
// =========================================================================

#[test]
fn t16_t17_performance_n1000() {
	let n = 1000u64;
	let value_size = 100; // 100-byte values

	// Build trie with 100-byte values
	let mut db = HashKeyDB::default();
	let mut root = Default::default();
	{
		let mut trie =
			TrieDBMutBuilder::<ExplicitKeyLayout>::new(&mut db, &mut root).build();
		for i in 1..=n {
			let key = Key::from_id(i);
			let value = vec![(i % 256) as u8; value_size];
			trie.insert(key.as_bytes(), &value).unwrap();
		}
	}

	// T16: Measure proof size (full tree)
	let gen_start = Instant::now();
	let (items, proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(1)), Some(&Key::from_id(n))).unwrap();
	let gen_time = gen_start.elapsed();

	let total_proof_size: usize = proof.encoded_nodes.iter().map(|n| n.len()).sum();
	let total_value_size: usize = items.iter().map(|(_, v)| v.len()).sum();
	let proof_overhead = total_proof_size - total_value_size;

	eprintln!("=== T16: Proof Size (N={}, value_size={}) ===", n, value_size);
	eprintln!("  Total proof size:     {} bytes ({:.1} KB)", total_proof_size, total_proof_size as f64 / 1024.0);
	eprintln!("  Total value data:     {} bytes ({:.1} KB)", total_value_size, total_value_size as f64 / 1024.0);
	eprintln!("  Proof overhead:       {} bytes ({:.1} KB)", proof_overhead, proof_overhead as f64 / 1024.0);
	eprintln!("  Number of nodes:      {}", proof.encoded_nodes.len());
	eprintln!("  Items returned:       {}", items.len());

	// T17: Measure verification time
	let verify_start = Instant::now();
	let verified =
		proof.verify(&root, Some(&Key::from_id(1)), Some(&Key::from_id(n))).unwrap();
	let verify_time = verify_start.elapsed();

	assert_eq!(verified.len(), n as usize);

	eprintln!("=== T17: Latency (N={}) ===", n);
	eprintln!("  Generation time:      {:?}", gen_time);
	eprintln!("  Verification time:    {:?}", verify_time);
	eprintln!("  Verify per item:      {:?}", verify_time / n as u32);

	// Also measure a sub-range proof [100, 200]
	let (sub_items, sub_proof) =
		generate_range_proof(&db, &root, Some(&Key::from_id(100)), Some(&Key::from_id(200)))
			.unwrap();
	let sub_proof_size: usize = sub_proof.encoded_nodes.iter().map(|n| n.len()).sum();
	let sub_value_size: usize = sub_items.iter().map(|(_, v)| v.len()).sum();
	let sub_overhead = sub_proof_size - sub_value_size;

	eprintln!("=== T16: Sub-range [100,200] of N={} ===", n);
	eprintln!("  Total proof size:     {} bytes ({:.1} KB)", sub_proof_size, sub_proof_size as f64 / 1024.0);
	eprintln!("  Value data:           {} bytes ({:.1} KB)", sub_value_size, sub_value_size as f64 / 1024.0);
	eprintln!("  Proof overhead:       {} bytes ({:.1} KB)", sub_overhead, sub_overhead as f64 / 1024.0);
	eprintln!("  Nodes:                {}", sub_proof.encoded_nodes.len());
	eprintln!("  Items:                {}", sub_items.len());

	let sub_verify_start = Instant::now();
	let sub_verified =
		sub_proof.verify(&root, Some(&Key::from_id(100)), Some(&Key::from_id(200))).unwrap();
	let sub_verify_time = sub_verify_start.elapsed();
	assert_eq!(sub_verified.len(), 101);

	eprintln!("  Sub-range verify:     {:?}", sub_verify_time);
}
