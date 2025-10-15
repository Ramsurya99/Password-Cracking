import hashlib
import string
import itertools
import multiprocessing
from functools import partial
from multiprocessing import Manager
import sys

# Load SHA1 hashes and user IDs
def load_hashes(password_file):
    hash_map = {}
    with open(password_file, 'r') as f:
        for line in f:
            user_id, sha1_hash = line.strip().split()
            hash_map[sha1_hash] = user_id
    return hash_map

# Load dictionary words
def load_dictionary(dict_path):
    with open(dict_path, 'r') as f:
        return [word.strip() for word in f if word.strip()]

# Worker for dictionary + digit suffix attack
def worker_dict_mode(words_chunk, hash_map, found_shared, max_digits):
    digits = [''.join(d) for i in range(max_digits + 1)
              for d in itertools.product(string.digits, repeat=i)]
    cracked = []
    total = len(words_chunk) * len(digits)
    counter = 0
    for word in words_chunk:
        for suffix in digits:
            counter += 1
            if counter % 100000 == 0:
                print(f"Progress (dict+digits): {counter}/{total} ({counter/total*100:.2f}%)", flush=True)
            candidate = word + suffix
            sha1 = hashlib.sha1(candidate.encode()).hexdigest()
            if sha1 in hash_map and sha1 not in found_shared:
                found_shared[sha1] = True
                user_id = hash_map[sha1]
                print(f"user {user_id} password: {candidate}")
                cracked.append((user_id, candidate))
                if len(found_shared) == len(hash_map):
                    return cracked
    return cracked

# Worker for word + word combinations
def worker_word_combinations(words_chunk, hash_map, full_dictionary, found_shared, max_words=2):
    cracked = []
    total = len(words_chunk) * (len(full_dictionary) ** (max_words - 1))
    counter = 0
    for word1 in words_chunk:
        for combo in itertools.product(full_dictionary, repeat=max_words - 1):
            counter += 1
            if counter % 100000 == 0:
                print(f"Progress (word+word): {counter}/{total} ({counter/total*100:.2f}%)", flush=True)
            combined_word = word1 + ''.join(combo)
            sha1 = hashlib.sha1(combined_word.encode()).hexdigest()
            if sha1 in hash_map and sha1 not in found_shared:
                found_shared[sha1] = True
                user_id = hash_map[sha1]
                print(f"user {user_id} password: {combined_word}")
                cracked.append((user_id, combined_word))
                if len(found_shared) == len(hash_map):
                    return cracked
    return cracked

# Worker for word + word + word combinations
def worker_word3_combinations(words_chunk, hash_map, full_dictionary, found_shared, max_words=3):
    cracked = []
    total = len(words_chunk) * (len(full_dictionary) ** (max_words - 1))
    counter = 0
    for word1 in words_chunk:
        for combo in itertools.product(full_dictionary, repeat=max_words - 1):
            counter += 1
            if counter % 100000 == 0:
                print(f"Progress (word+word+word): {counter}/{total} ({counter/total*100:.2f}%)", flush=True)
            combined_word = word1 + ''.join(combo)
            sha1 = hashlib.sha1(combined_word.encode()).hexdigest()
            if sha1 in hash_map and sha1 not in found_shared:
                found_shared[sha1] = True
                user_id = hash_map[sha1]
                print(f"user {user_id} password: {combined_word}")
                cracked.append((user_id, combined_word))
                if len(found_shared) == len(hash_map):
                    return cracked
    return cracked

# Worker for full 10-digit number attack (both padded and non-padded)
def worker_full_10digit_numbers(length_range, hash_map, found_shared):
    cracked = []
    start = 10**(length_range[0]-1)
    end = 10**length_range[1] - 1
    total = end - start + 1
    counter = 0
    for n in range(start, end + 1):
        counter += 1
        if counter % 1000000 == 0:
            print(f"Progress (10-digit): {counter}/{total} ({counter/total*100:.2f}%)", flush=True)
        candidate_plain = str(n)
        candidate_padded = candidate_plain.zfill(10)

        # Check plain number
        sha1_plain = hashlib.sha1(candidate_plain.encode()).hexdigest()
        if sha1_plain in hash_map and sha1_plain not in found_shared:
            found_shared[sha1_plain] = True
            user_id = hash_map[sha1_plain]
            print(f"user {user_id} password: {candidate_plain}")
            cracked.append((user_id, candidate_plain))
            if len(found_shared) == len(hash_map):
                return cracked

        # Check padded number
        if candidate_plain != candidate_padded:
            sha1_padded = hashlib.sha1(candidate_padded.encode()).hexdigest()
            if sha1_padded in hash_map and sha1_padded not in found_shared:
                found_shared[sha1_padded] = True
                user_id = hash_map[sha1_padded]
                print(f"user {user_id} password: {candidate_padded}")
                cracked.append((user_id, candidate_padded))
                if len(found_shared) == len(hash_map):
                    return cracked

    return cracked

# Save cracked passwords
def save_cracked(output_file, cracked_list):
    with open(output_file, 'w') as f:
        for user_id, password in cracked_list:
            f.write(f"{user_id} {password}\n")

# Chunkify for multiprocessing
def chunkify(lst, n):
    return [lst[i::n] for i in range(n)]

# Main function
def main():
    password_file = 'passwords.txt'
    dictionary_file = 'dictionary.txt'
    output_file = 'cracked_passwords.txt'

    num_processes = multiprocessing.cpu_count()
    max_suffix_digits = 6

    print("Loading hashes and dictionary...")
    hash_map = load_hashes(password_file)
    dictionary_words = load_dictionary(dictionary_file)
    manager = Manager()
    found_shared = manager.dict()

    # Dictionary + digits attack
    print("Starting dictionary + digits attack...")
    chunks = chunkify(dictionary_words, num_processes)
    with multiprocessing.Pool(processes=num_processes) as pool:
        func = partial(worker_dict_mode, hash_map=hash_map, found_shared=found_shared, max_digits=max_suffix_digits)
        results_dict = pool.map(func, chunks)

    # Word + Word attack
    print("Starting word+word attack...")
    chunks_words = chunkify(dictionary_words, num_processes)
    with multiprocessing.Pool(processes=num_processes) as pool:
        func_combo2 = partial(worker_word_combinations, hash_map=hash_map, full_dictionary=dictionary_words, found_shared=found_shared, max_words=2)
        results_combo2 = pool.map(func_combo2, chunks_words)

    # Word + Word + Word attack
    print("Starting word+word+word attack...")
    chunks_words3 = chunkify(dictionary_words, num_processes)
    with multiprocessing.Pool(processes=num_processes) as pool:
        func_combo3 = partial(worker_word3_combinations, hash_map=hash_map, full_dictionary=dictionary_words, found_shared=found_shared, max_words=3)
        results_combo3 = pool.map(func_combo3, chunks_words3)

    # Full 10-digit numbers attack
    print("Starting full 10-digit numbers attack (plain + padded)...")
    numeric_ranges = chunkify([(10, 10)], num_processes)
    with multiprocessing.Pool(processes=num_processes) as pool:
        func_full10 = partial(worker_full_10digit_numbers, hash_map=hash_map, found_shared=found_shared)
        results_full10 = pool.map(func_full10, numeric_ranges)

    # Merge all results
    cracked_all = [entry for sublist in results_dict + results_combo2 + results_combo3 + results_full10 for entry in sublist]
    cracked_unique = dict(cracked_all).items()

    print(f"\nFound {len(cracked_unique)} unique passwords. Saving results to '{output_file}'...")
    save_cracked(output_file, cracked_unique)
    print("Done.")

if __name__ == "__main__":
    main()
