import hashlib
import itertools
import math
import time
import tracemalloc
from typing import Tuple


# This function generates all possible passwords from the given character set (`charset`) with lengths ranging from 1 to `max_length`.
def generate_passwords(charset: str, max_length: int):
    if not charset:
        raise ValueError("Character set cannot be empty.")
    if max_length < 1:
        raise ValueError("Max length must be at least 1.")

    for len in range(1, max_length + 1):
        for chars in itertools.product(charset, repeat=len):
            yield ''.join(chars)


# This function hashes a given password using a specified algorithm and salt.
def hash_password(password: str, algorithm: str, salt: str) -> str:
    hash_options = ['sha256', 'sha1', 'md5', 'sha512', 'sha3_256']
    if salt is None or not isinstance(salt, str):
        raise ValueError("Salt must be a non-empty string.")
    if algorithm not in hash_options:
        raise ValueError("Unsupported hash algorithm.")

    salted_password = salt + password
    salted_password_bytes = salted_password.encode('utf-8')
    hash_function = getattr(hashlib, algorithm)

    hash_object = hash_function()
    hash_object.update(salted_password_bytes)
    hash_digest = hash_object.hexdigest()

    return hash_digest


# This function calculates the total number of possible combinations for passwords given the charset and maximum length.
def calculate_total_combinations(charset: str, max_length: int) -> int:
    length = len(charset)
    total_combinations = 0
    for num in range(1, max_length + 1):
        total_combinations += math.pow(length, num)
    return int(total_combinations)


# This function attempts to find the original password by generating all possible passwords and comparing their hashes to the target hash.
def brute_force_password(charset: str, max_length: int, target_hash: str, algorithm: str, salt: str) -> Tuple[str, int]:
    attemptings = 0
    for password in generate_passwords(charset, max_length):
        attemptings += 1
        hash_value = hash_password(password, algorithm, salt)
        if hash_value == target_hash:
            return password, attemptings

    return "", attemptings


# This function starts tracking performance metrics, specifically time and memory usage.
def measure_performance_start() -> float:
    start_time = time.time()
    tracemalloc.start()

    return start_time


# This function ends performance tracking and calculates the elapsed time, current memory usage, and peak memory usage.
def measure_performance_end(start_time: float) -> Tuple[float, float, float]:
    end_time = time.time()
    elapsed_time = end_time - start_time

    current_memory, peak_memory = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Convert memory usage from bytes to MB
    current_memory_mb = current_memory / (1024 ** 2)
    peak_memory_mb = peak_memory / (1024 ** 2)

    return elapsed_time, current_memory_mb, peak_memory_mb


# This function returns a character set based on the given option or a custom character set if specified.
def get_charset(option: str, custom_charset: str = '') -> str:
    lowercase = "abcdefghijklmnopqrstuvwxyz"
    uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    digits = "0123456789"
    mixed = lowercase + uppercase + digits
    options = ['lowercase', 'uppercase', 'digits', 'mixed' , 'custom']

    if option == 'custom':
        if custom_charset == '':
            raise ValueError("Custom charset must be provided when option is 'custom'.")

        return custom_charset

    if option not in options:
        raise ValueError("Invalid charset option. Choose from 'lowercase', 'uppercase', 'digits', 'mixed', 'custom'.")

    if option == 'lowercase':
        return lowercase
    if option == 'uppercase':
        return uppercase
    if option == 'digits':
        return digits
    if option == 'mixed':
        return mixed


# This function coordinates the brute force attack by calling the necessary functions and tracking performance.
def brute_force(target_hash: str, charset: str, max_length: int, algorithm: str, salt: str) -> Tuple[str, int, float, float, float, int]:
    total_combinations = calculate_total_combinations(charset, max_length)
    start_time = measure_performance_start()
    brute_force = brute_force_password(charset, max_length, target_hash, algorithm, salt)
    elapsed_time, current_memory, peak_memory = measure_performance_end(start_time)
    return brute_force[0], brute_force[1], elapsed_time, current_memory, peak_memory, total_combinations


# Example usage and test cases:
if __name__ == "__main__":
    charset_option = 'lowercase'  # Options: 'lowercase', 'uppercase', 'digits', 'mixed', 'custom'
    custom_charset = ''  # Define your custom charset here if option is 'custom'
    charset = get_charset(charset_option, custom_charset)
    print(f"Selected charset: {charset}")

    max_length = 4  # Limiting to length of 4 for demo purposes

    target_password = "password"
    algorithm = "sha256"
    salt = "sodium"

    target_hash = hash_password(target_password, algorithm, salt)
    print(f"Testing with target password: {target_password}, algorithm: {algorithm}, salt: {salt}")
    print(f"Target password hash: {target_hash}")

    cracked_password, attempts, time_taken, current_memory, peak_memory, total_combinations = brute_force(target_hash , charset , max_length , algorithm , salt)

    if cracked_password:
        print(f"Password found: {cracked_password} in {attempts} attempts out of {total_combinations} possible combinations")
    else:
        print(f"Password not found after {attempts} attempts out of {total_combinations} possible combinations")

    print(f"Time taken: {time_taken:.2f} seconds")
    print(f"Current memory usage: {current_memory:.6f} MB")
    print(f"Peak memory usage: {peak_memory:.6f} MB")
