import string
import secrets
import math
import getpass
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn

# Initialize Rich Console for dynamic terminal output
console = Console()

# Hardcoded top common passwords (subset of typical Top-500 lists)
COMMON_PASSWORDS = {
    # 0-9 and pure numeric
    "123456", "123456789", "12345", "12345678", "111111", "1234567", "1234567890",
    "12345678910", "123123", "11111111", "1234", "12345678901234567890", "123456780",
    "12301230", "000000", "0000", "123321", "666666", "1234567899", "102030",
    # QWERTY patterns
    "qwerty", "qwertyuiop", "asdfghjkl", "qazwsx", "zxcvbnm", "qwert", "qawzx", 
    "qwertyui", "asdfgh", "asdf",
    # Extremely common basic words
    "password", "password123", "admin", "admin123", "root", "toor", "default", 
    "pass", "secret", "welcome", "login", "guest", "test", "test1234", "user", 
    # Names and objects
    "dragon", "baseball", "football", "monkey", "shadow", "michael", "jessica", 
    "charlie", "thomas", "daniel", "hannah", "master", "superman", "batman", 
    "princess", "sunshine", "ninja", "hunter2", "trustno1", "letmein", "iloveyou"
}

def analyze_password(password):
    """
    Analyzes password properties: length, uppercase, lowercase, digits, symbols.
    Calculates entropy and a normalized score (0-100).
    """
    # 1. Properties
    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)
    
    # 2. Entropy calculations
    charset_size = 0
    if has_lower: charset_size += 26
    if has_upper: charset_size += 26
    if has_digit: charset_size += 10
    if has_symbol: charset_size += len(string.punctuation)
    
    # Avoid zero domain error logically
    if charset_size == 0:
        charset_size = 1
        
    # Entropy Formula: E = L * log2(R) where L = length, R = pool of unique characters
    entropy = length * math.log2(charset_size) if length > 0 else 0
    
    # 3. Base scoring Out of 100
    score = 0
    if length >= 8: score += 10
    if length >= 12: score += 15
    if length >= 16: score += 15
    if has_upper: score += 15
    if has_lower: score += 15
    if has_digit: score += 15
    if has_symbol: score += 15
    
    # 4. Dictionary Check
    is_common = password.lower() in COMMON_PASSWORDS
    if is_common:
        # Heavily penalize common passwords
        score = min(score, 10)
        entropy = 0 # Functionally zero entropy if known
        
    score = min(score, 100) # cap at 100
    
    return {
        "length": length,
        "has_upper": has_upper,
        "has_lower": has_lower,
        "has_digit": has_digit,
        "has_symbol": has_symbol,
        "charset_size": charset_size,
        "entropy": entropy,
        "score": score,
        "is_common": is_common
    }


def format_time(seconds):
    """
    Converts raw seconds into a human-readable time scale.
    """
    if seconds < 1: return "Instantly (< 1s)"
    elif seconds < 60: return f"{int(seconds)} seconds"
    elif seconds < 3600: return f"{int(seconds // 60)} minutes"
    elif seconds < 86400: return f"{int(seconds // 3600)} hours"
    elif seconds < 31536000: return f"{int(seconds // 86400)} days"
    elif seconds < 3153600000: return f"{int(seconds // 31536000)} years"
    else: return "Centuries (> 100 years)"


def calculate_crack_times(entropy):
    """
    Computes time-to-crack estimates for various attack infrastructures.
    """
    # Number of possible combinations based on entropy
    combinations = 2 ** entropy
    
    # Guesses per second
    speeds = {
        "Online attack (10/sec)": 10,
        "Offline single GPU (10B/sec)": 10 * 10**9,
        "100-GPU rig (1T/sec)": 1 * 10**12,
        "Cloud cluster (100T/sec)": 100 * 10**12
    }
    
    times = {}
    for name, attack_speed in speeds.items():
        seconds_to_crack = combinations / attack_speed
        times[name] = format_time(seconds_to_crack)
        
    return times


def generate_strong_password(length=16):
    """
    Generates a cryptographically secure random password as a suggestion.
    """
    # Define a rich character pool
    chars = string.ascii_letters + string.digits + string.punctuation
    # Build password using secrets module (cryptographically secure)
    while True:
        pwd = ''.join(secrets.choice(chars) for _ in range(length))
        # Ensure it contains all character types
        if (any(c.islower() for c in pwd)
            and any(c.isupper() for c in pwd)
            and sum(c.isdigit() for c in pwd) >= 3
            and any(c in string.punctuation for c in pwd)):
            return pwd


def display_dashboard(metrics, crack_times):
    """
    Builds the visual dashboard using Rich components (Tables, Panels, Bars).
    """
    # Set main color scheme depending on score
    if metrics['score'] < 50:
        color = "red"
        status = "WEAK"
    elif metrics['score'] < 80:
        color = "yellow"
        status = "MODERATE"
    else:
        color = "green"
        status = "STRONG"

    console.print(f"\n[bold {color}]==> Password Status: {status} <==[/bold {color}]\n")

    # 1. Properties Table
    table = Table(title="Password Composition", border_style="cyan")
    table.add_column("Property", style="bold cyan")
    table.add_column("Status", justify="center")

    table.add_row("Length >= 8", f"[{color}]✔" if metrics['length'] >= 8 else "[red]✘")
    table.add_row("Uppercase Letter", f"[{color}]✔" if metrics['has_upper'] else "[red]✘")
    table.add_row("Lowercase Letter", f"[{color}]✔" if metrics['has_lower'] else "[red]✘")
    table.add_row("Digit (0-9)", f"[{color}]✔" if metrics['has_digit'] else "[red]✘")
    table.add_row("Symbol (!@#, etc)", f"[{color}]✔" if metrics['has_symbol'] else "[red]✘")
    table.add_row("Not in Dictionary", "[red]✘" if metrics['is_common'] else f"[{color}]✔")

    # 2. Informational text (Entropy and warnings)
    info_text = (
        f"Length: {metrics['length']} Characters\n"
        f"Charset Size: {metrics['charset_size']} Categories\n"
        f"Entropy: {metrics['entropy']:.2f} Bits\n"
        f"Score: {metrics['score']}/100"
    )
    
    if metrics['is_common']:
        info_text += "\n\n[bold red]CRITICAL: Password found in top-500 common breaches![/bold red]"

    panel = Panel(info_text, title="Cryptography Metrics", border_style="magenta", expand=False)

    # 3. Brute Force Estimates Table
    brute_table = Table(title="Brute Force Time Estimator", border_style="red")
    brute_table.add_column("Threat Model", style="bold red")
    brute_table.add_column("Estimated Time", style="bold yellow")

    for model, t_est in crack_times.items():
        brute_table.add_row(model, t_est)

    # Output sequentially
    console.print(table)
    console.print(panel)
    console.print(brute_table)

    # 4. Strength Progress Bar
    console.print("\n[bold]Overall Score:[/bold]")
    with Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=50, complete_style=color),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
    ) as progress:
        progress.add_task(f"[{color}]Strength", total=100, completed=metrics['score'])


def main():
    """
    Main execution loop. Repeats until user exits.
    """
    # Print welcome banner
    console.print(Panel.fit(
        "[bold cyan]Local Password Strength & Brute Force Lab[/bold cyan]\n"
        "Evaluate, simulate attacks, and generate secure alternatives.",
        border_style="green"
    ))

    # Keep asking in a loop
    while True:
        console.print("\n[bold yellow]" + "-" * 50 + "[/bold yellow]")
        try:
            # Hide typing for security as requested
            passwd = getpass.getpass("Enter password to test (or type 'EXIT'): ")
        except KeyboardInterrupt:
            # Handle Ctrl+C gracefully
            console.print("\n[green]Caught exit signal. Goodbye![/green]")
            break
            
        if not passwd or passwd.strip().lower() == 'exit':
            console.print("[green]Exiting the Lab...[/green]")
            break

        # 1. Analyze
        metrics = analyze_password(passwd)
        
        # 2. Calculate times based on entropy
        crack_times = calculate_crack_times(metrics['entropy'])
        
        # 3. Output visuals
        display_dashboard(metrics, crack_times)
        
        # 4. Suggestion mechanism
        if metrics['score'] < 80:
            suggestion = generate_strong_password(length=16)
            console.print(f"\n[yellow]Your password isn't fully hardened.[/yellow]")
            console.print(f"Suggestion: [bold green]{suggestion}[/bold green] (or customize in a password manager)")


if __name__ == "__main__":
    main()
