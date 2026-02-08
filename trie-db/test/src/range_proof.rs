// Copyright 2026 Parity Technologies
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::{collections::HashSet, time::Instant};

use hash_db::{HashDB, Hasher, EMPTY_PREFIX};
use reference_trie::{RefHasher, ReferenceNodeCodec};
use trie_db::{
	decode_compact, encode_compact,
	node::{Node, Value},
	proof::{generate_proof, verify_proof},
	range::{generate_range_proof, ExplicitKeyLayout, Key, RangeProof, RangeProofError},
	DBValue, NodeCodec, Trie, TrieDBBuilder, TrieDBMutBuilder, TrieLayout, TrieMut,
};

type Layout = ExplicitKeyLayout<RefHasher, ReferenceNodeCodec<RefHasher>>;
type MemoryDB = memory_db::MemoryDB<
	<Layout as TrieLayout>::Hash,
	memory_db::HashKey<<Layout as TrieLayout>::Hash>,
	DBValue,
>;

fn make_key(id: u64) -> Key {
	Key::from_id(id)
}

fn make_value(id: u64) -> Vec<u8> {
	let mut value = vec![0u8; 96];
	value[..8].copy_from_slice(&id.to_be_bytes());
	for (i, byte) in value.iter_mut().enumerate().skip(8) {
		*byte = (id as u8).wrapping_add(i as u8);
	}
	value
}

fn build_sequential_trie(count: u64) -> (MemoryDB, <RefHasher as Hasher>::Out) {
	let ids = (1..=count).collect::<Vec<_>>();
	build_trie_from_ids(&ids)
}

fn build_trie_from_ids(ids: &[u64]) -> (MemoryDB, <RefHasher as Hasher>::Out) {
	let mut db = MemoryDB::default();
	let mut root = Default::default();
	{
		let mut trie = TrieDBMutBuilder::<Layout>::new(&mut db, &mut root).build();
		for id in ids {
			let key = make_key(*id);
			let value = make_value(*id);
			trie.insert(key.as_bytes(), &value).unwrap();
		}
	}
	(db, root)
}

fn mutate_value(value: &[u8]) -> Vec<u8> {
	let mut tampered = value.to_vec();
	if tampered.is_empty() {
		tampered.push(1);
	} else {
		tampered[0] ^= 0x01;
	}
	tampered
}

fn tamper_first_inline_value_node(encoded_node: &mut Vec<u8>) -> bool {
	let node = match <Layout as TrieLayout>::Codec::decode(encoded_node.as_slice()) {
		Ok(node) => node,
		Err(_) => return false,
	};

	let rewritten = match node {
		Node::Leaf(partial, Value::Inline(value)) => {
			let tampered = mutate_value(value);
			Some(<Layout as TrieLayout>::Codec::leaf_node(
				partial.right_iter(),
				partial.len(),
				Value::Inline(&tampered),
			))
		},
		_ => None,
	};

	if let Some(new_node) = rewritten {
		*encoded_node = new_node;
		true
	} else {
		false
	}
}

fn tamper_first_proof_value(proof: &RangeProof) -> RangeProof {
	let mut tampered = proof.clone();
	let changed = tampered.encoded_nodes_mut().iter_mut().any(tamper_first_inline_value_node);
	assert!(changed, "expected at least one node with an inline value to tamper");
	tampered
}

fn remove_mid_branch_node(proof: &RangeProof) -> RangeProof {
	let mut tampered = proof.clone();
	let mut branch_indices = Vec::new();
	for (index, encoded) in tampered.encoded_nodes().iter().enumerate() {
		if let Ok(node) = <Layout as TrieLayout>::Codec::decode(encoded) {
			if matches!(node, Node::Branch(_, _) | Node::NibbledBranch(_, _, _)) && index > 0 {
				branch_indices.push(index);
			}
		}
	}

	assert!(!branch_indices.is_empty(), "expected at least one non-root branch node in proof");
	let remove_index = branch_indices[branch_indices.len() / 2];
	tampered.encoded_nodes_mut().remove(remove_index);
	tampered
}

fn remove_first_leaf_node(proof: &RangeProof) -> RangeProof {
	let mut tampered = proof.clone();
	let index = tampered
		.encoded_nodes()
		.iter()
		.enumerate()
		.find_map(|(index, encoded)| match <Layout as TrieLayout>::Codec::decode(encoded) {
			Ok(Node::Leaf(_, _)) => Some(index),
			_ => None,
		})
		.expect("expected at least one leaf node in proof");
	tampered.encoded_nodes_mut().remove(index);
	tampered
}

fn range_values(start: u64, end: u64) -> (Key, Key, Vec<(Key, Vec<u8>)>) {
	let start_key = make_key(start);
	let end_key = make_key(end);
	let expected = (start..=end).map(|id| (make_key(id), make_value(id))).collect();
	(start_key, end_key, expected)
}

fn expected_for_ids(ids: &[u64], start: u64, end: u64) -> Vec<(Key, Vec<u8>)> {
	ids.iter()
		.copied()
		.filter(|id| *id >= start && *id <= end)
		.map(|id| (make_key(id), make_value(id)))
		.collect()
}

fn assert_round_trip(count: u64, start: Option<u64>, end: Option<u64>) {
	let (db, root) = build_sequential_trie(count);
	let start_key = start.map(make_key);
	let end_key = end.map(make_key);
	let start_id = start.unwrap_or(1);
	let end_id = end.unwrap_or(count);

	let (items, proof) =
		generate_range_proof::<Layout>(&db, &root, start_key.as_ref(), end_key.as_ref()).unwrap();
	let verified = proof.verify::<Layout>(&root, start_key.as_ref(), end_key.as_ref()).unwrap();
	let expected = (start_id..=end_id).map(|id| (make_key(id), make_value(id))).collect::<Vec<_>>();

	assert_eq!(items, expected);
	assert_eq!(verified, expected);
}

#[test]
fn t1_round_trip_verification_matrix() {
	for &count in &[10, 100, 1000] {
		assert_round_trip(count, Some(1), Some(count));
		assert_round_trip(count, Some(count / 2), Some(count / 2));
		assert_round_trip(count, Some(count / 4), Some((count * 3) / 4));
		assert_round_trip(count, Some(1), Some(10.min(count)));
		assert_round_trip(count, Some((count - 9).max(1)), Some(count));
	}
}

#[test]
fn t1_round_trip_verification_n100() {
	let (db, root) = build_sequential_trie(100);
	let (start_key, end_key, expected) = range_values(25, 75);
	let (items, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
	assert_eq!(items, expected);
	let verified = proof.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).unwrap();
	assert_eq!(verified, expected);
}

#[test]
fn t3_soundness_tampered_values_fail() {
	let (db, root) = build_sequential_trie(200);
	let start_key = make_key(30);
	let end_key = make_key(120);
	let (_, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
	let tampered = tamper_first_proof_value(&proof);

	match tampered.verify::<Layout>(&root, Some(&start_key), Some(&end_key)) {
		Err(RangeProofError::RootMismatch { .. }) => {},
		Err(_) => {},
		Ok(_) => panic!("tampered value unexpectedly verified"),
	}
}

#[test]
fn t2_completeness_removed_leaf_fails() {
	let (db, root) = build_sequential_trie(200);
	let start_key = make_key(50);
	let end_key = make_key(150);
	let (_, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
	let tampered = remove_first_leaf_node(&proof);
	let result = tampered.verify::<Layout>(&root, Some(&start_key), Some(&end_key));
	assert!(result.is_err(), "proof with removed leaf unexpectedly verified");
}

#[test]
fn t4_tampered_proof_rejection() {
	let (db, root) = build_sequential_trie(200);
	let start_key = make_key(60);
	let end_key = make_key(90);
	let (_, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();

	let mut flipped = proof.clone();
	flipped.encoded_nodes_mut()[0][0] ^= 0x01;
	assert!(flipped.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).is_err());

	let mut truncated = proof.clone();
	truncated.encoded_nodes_mut().pop();
	assert!(truncated.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).is_err());

	let mut reordered = proof.clone();
	if reordered.encoded_nodes().len() >= 2 {
		reordered.encoded_nodes_mut().swap(0, 1);
		assert!(reordered.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).is_err());
	}
}

#[test]
fn t5_empty_range() {
	let (db, root) = build_sequential_trie(100);
	let start_key = make_key(200);
	let end_key = make_key(300);
	let (items, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
	assert!(items.is_empty());
	let verified = proof.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).unwrap();
	assert!(verified.is_empty());
}

#[test]
fn t6_non_existent_boundaries() {
	let ids = (1..=199).step_by(2).collect::<Vec<_>>();
	let (db, root) = build_trie_from_ids(&ids);
	let start_key = make_key(20);
	let end_key = make_key(30);
	let expected = expected_for_ids(&ids, 20, 30);
	let (items, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
	let verified = proof.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).unwrap();
	assert_eq!(items, expected);
	assert_eq!(verified, expected);
}

#[test]
fn t7_gaps_deleted_keys() {
	let (mut db, mut root) = build_sequential_trie(100);
	{
		let mut trie = TrieDBMutBuilder::<Layout>::from_existing(&mut db, &mut root).build();
		for id in 50..=60 {
			let key = make_key(id);
			trie.remove(key.as_bytes()).unwrap();
		}
	}

	let start_key = make_key(1);
	let end_key = make_key(100);
	let (items, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
	let verified = proof.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).unwrap();

	assert_eq!(items.len(), 89);
	assert_eq!(verified.len(), 89);
	assert!(!items.iter().any(|(k, _)| (50..=60).contains(&k.to_id())));
}

#[test]
fn t8_single_key_range() {
	let (db, root) = build_sequential_trie(100);

	let key_existing = make_key(42);
	let (items_existing, proof_existing) =
		generate_range_proof::<Layout>(&db, &root, Some(&key_existing), Some(&key_existing))
			.unwrap();
	let verified_existing = proof_existing
		.verify::<Layout>(&root, Some(&key_existing), Some(&key_existing))
		.unwrap();
	assert_eq!(items_existing, vec![(key_existing, make_value(42))]);
	assert_eq!(verified_existing, vec![(key_existing, make_value(42))]);

	let key_missing = make_key(142);
	let (items_missing, proof_missing) =
		generate_range_proof::<Layout>(&db, &root, Some(&key_missing), Some(&key_missing)).unwrap();
	let verified_missing = proof_missing
		.verify::<Layout>(&root, Some(&key_missing), Some(&key_missing))
		.unwrap();
	assert!(items_missing.is_empty());
	assert!(verified_missing.is_empty());
}

#[test]
fn t9_ordering_preservation() {
	let mut previous = make_key(1);
	for id in 2..=10_000 {
		let key = make_key(id);
		assert!(previous.as_bytes() < key.as_bytes());
		previous = key;
	}
}

#[test]
fn t10_round_trip_through_trie_get() {
	let (db, root) = build_sequential_trie(100);
	let trie = TrieDBBuilder::<Layout>::new(&db, &root).build();
	for id in 1..=100 {
		let key = make_key(id);
		let value = trie.get(key.as_bytes()).unwrap().unwrap();
		assert_eq!(value, make_value(id));
	}
}

#[test]
fn t11_key_boundaries_and_sentinels() {
	let min_valid = make_key(1);
	let max_valid = make_key(u64::MAX - 1);
	assert_eq!(min_valid.to_id(), 1);
	assert_eq!(max_valid.to_id(), u64::MAX - 1);
	assert_eq!(Key::MIN.to_id(), 0);
	assert_eq!(Key::MAX.to_id(), u64::MAX);
	assert!(Key::MIN < min_valid);
	assert!(max_valid < Key::MAX);
}

#[test]
fn t12_full_stack_range_proof_sequential() {
	let (db, root) = build_sequential_trie(1000);
	let start_key = make_key(100);
	let end_key = make_key(200);
	let expected = (100..=200).map(|id| (make_key(id), make_value(id))).collect::<Vec<_>>();
	let (_, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
	let verified = proof.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).unwrap();
	assert_eq!(verified, expected);
}

#[test]
fn t13_pagination_simulation() {
	let (db, root) = build_sequential_trie(10_000);
	let mut seen = HashSet::new();

	for page_start in (1..=10_000).step_by(100) {
		let page_end = (page_start + 99).min(10_000);
		let start_key = make_key(page_start);
		let end_key = make_key(page_end);
		let (items, proof) =
			generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
		let verified = proof.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).unwrap();
		assert_eq!(items, verified);
		for (key, _) in verified {
			let inserted = seen.insert(key.to_id());
			assert!(inserted);
		}
	}

	assert_eq!(seen.len(), 10_000);
	for id in 1..=10_000 {
		assert!(seen.contains(&id));
	}
}

#[test]
fn t14_open_bounds_full_tree() {
	let (db, root) = build_sequential_trie(500);
	let (items, proof) = generate_range_proof::<Layout>(&db, &root, None, None).unwrap();
	let verified = proof.verify::<Layout>(&root, None, None).unwrap();
	assert_eq!(items.len(), 500);
	assert_eq!(verified.len(), 500);
	assert_eq!(items, verified);
}

#[test]
fn t15_after_mutations_old_root_fails() {
	let ids = (1..=100).filter(|id| *id != 25).collect::<Vec<_>>();
	let (mut db, old_root) = build_trie_from_ids(&ids);
	let start_key = make_key(20);
	let end_key = make_key(30);

	let (_, old_proof) =
		generate_range_proof::<Layout>(&db, &old_root, Some(&start_key), Some(&end_key)).unwrap();
	let old_verified =
		old_proof.verify::<Layout>(&old_root, Some(&start_key), Some(&end_key)).unwrap();
	assert!(!old_verified.iter().any(|(k, _)| k.to_id() == 25));

	let mut new_root = old_root;
	{
		let mut trie = TrieDBMutBuilder::<Layout>::from_existing(&mut db, &mut new_root).build();
		let key = make_key(25);
		let value = make_value(25);
		trie.insert(key.as_bytes(), &value).unwrap();
	}
	let (_, new_proof) =
		generate_range_proof::<Layout>(&db, &new_root, Some(&start_key), Some(&end_key)).unwrap();
	let new_verified =
		new_proof.verify::<Layout>(&new_root, Some(&start_key), Some(&end_key)).unwrap();
	assert!(new_verified.iter().any(|(k, _)| k.to_id() == 25));
	assert!(matches!(
		old_proof.verify::<Layout>(&new_root, Some(&start_key), Some(&end_key)),
		Err(RangeProofError::RootMismatch { .. })
	));
}

#[test]
fn t16_proof_size_measurement() {
	for &count in &[100u64, 1000u64, 10_000u64] {
		let (db, root) = build_sequential_trie(count);

		let (full_items, full_proof) =
			generate_range_proof::<Layout>(&db, &root, None, None).unwrap();
		let full_total: usize = full_proof.encoded_nodes().iter().map(Vec::len).sum();
		let full_values: usize = full_items.iter().map(|(_, value)| value.len()).sum();
		let full_overhead = full_total.saturating_sub(full_values);

		let range_end = 100u64.min(count);
		let (_, hundred_proof) = generate_range_proof::<Layout>(
			&db,
			&root,
			Some(&make_key(1)),
			Some(&make_key(range_end)),
		)
		.unwrap();
		let hundred_total: usize = hundred_proof.encoded_nodes().iter().map(Vec::len).sum();

		eprintln!(
			"T16 size (N={}): full_total={} full_overhead={} 100-key-range={}",
			count, full_total, full_overhead, hundred_total
		);

		assert!(full_total > 0);
		assert!(hundred_total > 0);
		if count <= 10_000 {
			assert!(
				full_overhead < 50 * 1024,
				"proof overhead threshold failed for N={count}: {} bytes",
				full_overhead
			);
		}
	}
}

#[test]
fn t17_generation_and_verification_latency() {
	for &count in &[100u64, 1000u64, 10_000u64] {
		let (db, root) = build_sequential_trie(count);
		let (start_id, end_id, point_id) = match count {
			100 => (1, 100, 50),
			1000 => (401, 500, 450),
			10_000 => (4901, 5000, 4950),
			_ => unreachable!(),
		};
		let leaf_count = (end_id - start_id + 1) as u128;
		let start_key = make_key(start_id);
		let end_key = make_key(end_id);

		let gen_start = Instant::now();
		let (_, proof) =
			generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
		let generate_elapsed = gen_start.elapsed();

		let repeats = 20u32;
		let verify_start = Instant::now();
		for _ in 0..repeats {
			let _ = proof.verify::<Layout>(&root, Some(&start_key), Some(&end_key)).unwrap();
		}
		let range_verify_total = verify_start.elapsed();
		let range_verify_per_leaf_ns =
			range_verify_total.as_nanos() / (repeats as u128 * leaf_count);

		let point_key = make_key(point_id);
		let point_key_bytes = point_key.as_bytes().to_vec();
		let point_value = TrieDBBuilder::<Layout>::new(&db, &root)
			.build()
			.get(&point_key_bytes)
			.unwrap()
			.unwrap();
		let point_proof =
			generate_proof::<_, Layout, _, _>(&db, &root, [&point_key_bytes]).unwrap();
		let point_items = [(&point_key_bytes[..], Some(point_value.as_slice()))];

		let point_verify_start = Instant::now();
		for _ in 0..repeats {
			verify_proof::<Layout, _, _, _>(&root, &point_proof, point_items.iter()).unwrap();
		}
		let point_verify_total = point_verify_start.elapsed();
		let point_verify_ns = point_verify_total.as_nanos() / repeats as u128;

		eprintln!(
			"T17 latency (N={}): generate={:?}, range_verify_per_leaf={}ns, point_verify={}ns",
			count, generate_elapsed, range_verify_per_leaf_ns, point_verify_ns
		);

		assert!(
			range_verify_per_leaf_ns <= point_verify_ns.saturating_mul(2).saturating_add(1),
			"amortized verify threshold failed for N={count}: {} > {}",
			range_verify_per_leaf_ns,
			point_verify_ns.saturating_mul(2).saturating_add(1)
		);
	}
}

#[test]
fn t19_proof_for_wrong_root_fails() {
	let (db, root_a) = build_sequential_trie(200);
	let (_, root_b) = build_sequential_trie(201);
	let start_key = make_key(40);
	let end_key = make_key(80);
	let (_, proof) =
		generate_range_proof::<Layout>(&db, &root_a, Some(&start_key), Some(&end_key)).unwrap();

	assert!(matches!(
		proof.verify::<Layout>(&root_b, Some(&start_key), Some(&end_key)),
		Err(RangeProofError::RootMismatch { .. })
	));
}

#[test]
fn t20_proof_from_different_trie_fails() {
	let (db_a, root_a) = build_sequential_trie(300);
	let mut db_b = MemoryDB::default();
	let mut root_b = Default::default();
	{
		let mut trie = TrieDBMutBuilder::<Layout>::new(&mut db_b, &mut root_b).build();
		for id in 1..=300 {
			let key = make_key(id);
			let mut value = make_value(id);
			value.push(0xAA);
			trie.insert(key.as_bytes(), &value).unwrap();
		}
	}

	let start_key = make_key(100);
	let end_key = make_key(200);
	let (_, proof) =
		generate_range_proof::<Layout>(&db_a, &root_a, Some(&start_key), Some(&end_key)).unwrap();

	assert!(matches!(
		proof.verify::<Layout>(&root_b, Some(&start_key), Some(&end_key)),
		Err(RangeProofError::RootMismatch { .. })
	));
}

#[test]
fn t21_missing_interior_branch_node_fails() {
	let (db, root) = build_sequential_trie(1000);
	let start_key = make_key(1);
	let end_key = make_key(1000);
	let (_, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
	let tampered = remove_mid_branch_node(&proof);

	let result = tampered.verify::<Layout>(&root, Some(&start_key), Some(&end_key));
	if let Err(err) = &result {
		eprintln!("T21 failure mode: {err}");
	}
	assert!(result.is_err(), "missing interior branch node unexpectedly verified");
}

#[test]
fn t22_missing_boundary_branch_node_fails() {
	let (db, root) = build_sequential_trie(1000);
	let start_key = make_key(400);
	let end_key = make_key(600);
	let (_, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();
	let tampered = remove_mid_branch_node(&proof);

	let result = tampered.verify::<Layout>(&root, Some(&start_key), Some(&end_key));
	if let Err(err) = &result {
		eprintln!("T22 failure mode: {err}");
	}
	assert!(result.is_err(), "missing boundary branch node unexpectedly verified");
}

#[test]
fn t23_value_substitution_decode_reencode_fails() {
	let (db, root) = build_sequential_trie(100);
	let start_key = make_key(1);
	let end_key = make_key(100);
	let (_, proof) =
		generate_range_proof::<Layout>(&db, &root, Some(&start_key), Some(&end_key)).unwrap();

	let mut partial_db = MemoryDB::default();
	let (decoded_root, used) =
		decode_compact::<Layout, _>(&mut partial_db, proof.encoded_nodes()).unwrap();
	assert_eq!(decoded_root, root);
	assert_eq!(used, proof.encoded_nodes().len());

	let mut drained = partial_db.drain();
	let tampered_any =
		drained.values_mut().any(|(encoded, _)| tamper_first_inline_value_node(encoded));
	assert!(tampered_any, "expected at least one encoded value node to tamper");

	let mut tampered_db = MemoryDB::default();
	for (hash, (encoded, _)) in drained {
		tampered_db.emplace(hash, EMPTY_PREFIX, encoded);
	}

	let tampered_trie = TrieDBBuilder::<Layout>::new(&tampered_db, &root).build();
	let tampered_encoded = encode_compact::<Layout>(&tampered_trie).unwrap();
	let tampered_proof = RangeProof::new(tampered_encoded);

	let result = tampered_proof.verify::<Layout>(&root, Some(&start_key), Some(&end_key));
	assert!(result.is_err(), "tampered decode/re-encode proof unexpectedly verified");
}
