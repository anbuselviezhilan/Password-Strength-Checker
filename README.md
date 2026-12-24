# Password Coach

A command-line tool that rates a password the way an attacker would try to guess it, and says how to make it stronger. It never shows, saves or sends a password.

**Built for:** Workora Cyber Security, Task 1 (Password Strength Checker)

![The tool running in a terminal](screenshot.png)

## What it does

- Checks a password policy: length, the four kinds of character, and no user name inside
- Shows the simple character-set estimate next to a realistic one
- Finds common words (even with @ for a), sequences, repeats, keyboard rows, years and breached passwords
- Works out the cheapest way to guess the whole password, in bits and in time
- Rates it Weak, Moderate, Strong or Exceptional, with advice that never repeats the password
- Rates a whole practice file at once and saves the results without passwords

## Run it

1. Install Python 3.10 or newer.
2. Rate a password: `python coach.py` (nothing shows as you type).
3. Rate the practice passwords: `python coach.py --file data/practice-passwords.csv`.
4. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I tested the password coach using 21 practice passwords.
  The tool successfully classified passwords into Weak, Moderate, Strong and Exceptional categories.

## Use it responsibly

Test only your own passwords and the practice files. The tool never prints, saves or sends a password, and the practice lists in data/ are made up.

## What this project taught me

I learned how password strength is calculated using entropy and common password patterns.
The most challenging part was identifying sequences and calculating realistic guessing time.
I also learned how to test python programs and generate reports safely.
![Practice Password Results table](21%20password%20check.png)
![15 of 15 Check passed](15%20of%2015%20pass%20check.png)
