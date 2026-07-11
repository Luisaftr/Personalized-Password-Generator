"""
Personalized Password Generator
___________________________________________________________________________________________________________-
Interactive password generator (random or memorable) with a security-rule
check and an automatic audit log of everything the program does.

Logs are written automatically (via the `logging` module) to:
    /logs/app.log

Run:
    python password_generator.py
"""

#_____________________________________________________________________________________
# IMPORTS (LIBRARIES)
#_____________________________________________________________________________________

import logging
import os
import random
import string
from datetime import datetime

#_____________________________________________________________________________________
# 1. LOGGING SETUP
#_____________________________________________________________________________________
# All logs are written to /logs/app.log, next to this script. The folder is
# created automatically if it doesn't exist yet — no manual setup needed.

LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOG_DIR, "app.log")

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s — [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger("password_generator")

                                                                                            # Print logs to the console so the user sees feedback while using the program (this does NOT affect what gets written to the log file).

console_handler = logging.StreamHandler()
console_handler.setLevel(logging.INFO)
console_handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
logger.addHandler(console_handler)


#_____________________________________________________________________________________
# 2. CONSTANTS
#_____________________________________________________________________________________

MIN_LENGTH = 4
MIN_SECURITY_PARAMS = 2  																			# at least 2 of: uppercase, numbers, symbols
SYMBOLS = "!@#$%^&*()-_=+"

MEMORABLE_WORDS = [
    "tiger", "planet", "coffee", "river", "shadow", "cloud", "guitar",
    "forest", "rocket", "candle", "winter", "orange", "silver", "pixel",
    "comet", "island", "maple", "falcon", "ember", "quartz",
]


#_____________________________________________________________________________________
# 3. PASSWORD GENERATION LOGIC
#_____________________________________________________________________________________

def generate_random_password(length, use_upper, use_numbers, use_symbols):
    """Builds a random password from the selected character sets."""
    pool = list(string.ascii_lowercase)

    if use_upper:
        pool += list(string.ascii_uppercase)
    if use_numbers:
        pool += list(string.digits)
    if use_symbols:
        pool += list(SYMBOLS)

    password = "".join(random.choice(pool) for _ in range(length))
    logger.info(
        "Random password generated (length=%d, upper=%s, numbers=%s, symbols=%s)",
        length, use_upper, use_numbers, use_symbols,
    )
    return password


def generate_memorable_password(keyword, length, use_upper, use_numbers, use_symbols):
    """
    Builds a 'memorable' password around a user-provided keyword, combined
    with a random dictionary word, then padded with extra characters (from
    the selected security parameters) until it reaches the requested length.
    """
    keyword = keyword.strip()
    extra_word = random.choice(MEMORABLE_WORDS)

    base = f"{keyword}-{extra_word}"

    if use_upper:
                                                                                        # Capitalize the keyword so it stands out and stays easy to recall.
        base = "-".join(part.capitalize() for part in base.split("-"))

    if len(base) > length:
                                                                                        # The keyword itself is already longer than the requested length.
                                                                                        # We keep the keyword intact (it must stay memorable/recognizable)
                                                                                        # and log that the final password ended up longer than requested.
        logger.warning(
            "Keyword + word (%d chars) exceeds requested length (%d) — "
            "keeping keyword intact instead of truncating it",
            len(base), length,
        )
        password = base
    else:
                                                                                        # Pad with numbers/symbols/letters until we reach the target length.
        pad_pool = []
        if use_numbers:
            pad_pool += list(string.digits)
        if use_symbols:
            pad_pool += list(SYMBOLS)
        if not pad_pool:
            pad_pool = list(string.ascii_lowercase)

        padding_needed = length - len(base)
        padding = "".join(random.choice(pad_pool) for _ in range(padding_needed))
        password = base + padding

    logger.info(
        'Memorable password generated (keyword="%s", length=%d, upper=%s, '
        "numbers=%s, symbols=%s)",
        keyword, length, use_upper, use_numbers, use_symbols,
    )
    return password


#_____________________________________________________________________________________
# 4. FILE MANAGEMENT (saving the generated password)
#_____________________________________________________________________________________

def save_password_to_file(password, filename="generated_passwords.txt"):
    """Appends the generated password to a text file, with error handling."""
    try:
        with open(filename, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - {password}\n")
        logger.info('Password saved successfully to "%s"', filename)
    except PermissionError:
        logger.error('Could not write to "%s": permission denied', filename)
    except OSError as e:
        logger.error('Could not write to "%s": %s', filename, e)


#_____________________________________________________________________________________
# 5. USER INPUT HELPERS (with validation + logging of bad input)
#_____________________________________________________________________________________

def ask_menu_choice():
    """Interactive menu to choose the password type. Returns 'random' or 'memorable'."""
    while True:
        print("\n=== Personalized Password Generator ===")
        print("1) Random password")
        print("2) Memorable password")
        choice = input("Choose an option (1/2): ").strip()

        if choice == "1":
            return "random"
        elif choice == "2":
            return "memorable"
        else:
            logger.warning('Invalid menu choice: "%s"', choice)
            print("Invalid option, please enter 1 or 2.\n")


def ask_yes_no(prompt):
    answer = input(f"{prompt} (y/n): ").strip().lower()
    if answer not in ("y", "n", "yes", "no"):
        logger.warning('Invalid yes/no input received: "%s" — defaulting to "n"', answer)
        return False
    return answer in ("y", "yes")


def ask_length():
    while True:
        raw = input(f"Password length (minimum {MIN_LENGTH}): ").strip()
        try:
            length = int(raw)
        except ValueError:
            logger.warning('Invalid length input "%s" — not a number', raw)
            print("Please enter a valid number.")
            continue

        if length < MIN_LENGTH:
            logger.warning(
                "Requested password length %d is too short — minimum is %d",
                length, MIN_LENGTH,
            )
            print(f"Length must be at least {MIN_LENGTH} characters.")
            continue

        return length


def ask_keyword():
    while True:
        keyword = input("Enter a keyword to build your memorable password: ").strip()
        if keyword == "":
            logger.warning("Empty keyword entered — asking again")
            print("Keyword cannot be empty.")
            continue
        return keyword


def ask_security_params():
    """
    Asks for uppercase/numbers/symbols and enforces that at least
    MIN_SECURITY_PARAMS of them are selected before continuing.
    """
    print(
        f"\nNote: your password must include at least {MIN_SECURITY_PARAMS} "
        "of the following security parameters: uppercase letters, numbers, "
        "or special symbols.\n"
    )

    while True:
        use_upper = ask_yes_no("Include uppercase letters?")
        use_numbers = ask_yes_no("Include numbers?")
        use_symbols = ask_yes_no("Include special symbols?")

        selected = sum([use_upper, use_numbers, use_symbols])

        if selected >= MIN_SECURITY_PARAMS:
            return use_upper, use_numbers, use_symbols

        logger.warning(
            "Only %d security parameter(s) selected — minimum required is %d",
            selected, MIN_SECURITY_PARAMS,
        )
        print(
            f"\nYou only selected {selected} security parameter(s). "
            f"Please select at least {MIN_SECURITY_PARAMS}.\n"
        )


#_____________________________________________________________________________________
# 6. MAIN PROGRAM
#_____________________________________________________________________________________

def main():
    logger.info("Program started")

    password_type = ask_menu_choice()
    length = ask_length()
    use_upper, use_numbers, use_symbols = ask_security_params()

    try:
        if password_type == "memorable":
            keyword = ask_keyword()
            password = generate_memorable_password(
                keyword, length, use_upper, use_numbers, use_symbols
            )
        else:
            password = generate_random_password(length, use_upper, use_numbers, use_symbols)

        print(f"\nYour password: {password}\n")

        if ask_yes_no("Save this password to a file?"):
            save_password_to_file(password)

    except ValueError as e:
        logger.error("Password generation failed: %s", e)
        print(f"Error: {e}")

    logger.info("Program finished")


if __name__ == "__main__":
    main()
