# 🔐 Password Strength & Brute Force Lab

An interactive Python terminal application that analyzes password strength, calculates cryptographic entropy, and estimates brute-force cracking times across various hardware infrastructures. Built with rich text and beautiful terminal visuals.

## ✨ Features
- **Hidden Input:** Securely enter passwords without echoing them to the screen.
- **Robust Strength Analysis:** Evaluates length, and complexity (uppercase, lowercase, digits, symbols), scoring out of 100.
- **Entropy Calculation:** Computes the character set pool and length to establish bits of cryptographic entropy.
- **Hardware Cracking Estimates:** Shows time-to-crack estimates for:
  - Online attacks (10 guesses/sec)
  - Offline single GPU (10 Billion/sec)
  - 100-GPU rigs (1 Trillion/sec)
  - Cloud clusters (100 Trillion/sec)
- **Common Password Check:** Penalizes scores heavily if the password matches a curated list of heavily used/breached passwords.
- **Auto-Suggestions:** Generates and suggests cryptographically secure passwords if yours is weak.
- **Rich Dashboards:** Detailed visualization using tables, panels, and progress bars.

## 🚀 Getting Started

### Prerequisites
- Python 3.9+

### Installation
1. Clone the repository:
   ```bash
   git clone https://github.com/YOUR_USERNAME/password-lab.git
   cd password-lab
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the lab:
   ```bash
   python password_lab.py
   ```

## 🛠️ Built With
* [Python](https://www.python.org/) - Standard library (`math`, `string`, `secrets`, `getpass`)
* [Rich](https://rich.readthedocs.io/) - Used for beautiful terminal formatting and tables

## 📝 License
This project is licensed under the MIT License.
