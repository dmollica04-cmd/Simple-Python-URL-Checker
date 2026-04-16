#Import libraries
import os                                       #For file handling
import re                                       #For regular expressions
import random                                   #For random number generation
import pickle                                   #For saving and loading the model
import numpy as np                              #For numerical arrays

from urllib.parse import urlparse               #For parsing URLs         
import tldextract                               #For extracting domain and TLD from URLs
import Levenshtein                              #For comparing strings

from sklearn.model_selection import train_test_split    #For splitting dataset into training and testing
from sklearn.ensemble import RandomForestClassifier     #For machine learning model

#Feature exactactor, URL to numeric functions
#Converts URL to numeric values that the ML model can use
#List of known brand domains to check fro typosquatting

BRAND_DOMAINS = [
    "google.com",
    "paypal.com",
    "amazon.com",
    "bankofamerica.com",
    "facebook.com",
    "apple.com",
    "microsoft.com"
]

#List of suspicious keywords commenly found in phishing URLs

SUSPICIOUS_KEYWORDS = ["login", "verify", "update", "secure", "account", "banking", "confirm", "bank", "xyz", "sbs", "online", "shop", "offer", ]

def contains_ip(url: str) -> int:
    pattern = r"http[s]?://(\d{1,3}\.){3}\d{1,3}"
    return 1 if re.search(pattern, url) else 0

#Length of URL, commonly longer URls are more likely phishing

def url_length(url: str) -> int:
    return len(url)

#Detect if URL has an IP address instead of a normal domain

def count_dots(url: str) -> int:
    return url.count(".")

#Count special characters, which are often used in fake URLs

def count_special_chars(url: str) -> int:
    special_char = "@#$%^&*()-_!~=+"
    return sum(c in special_char for c in url)

#Check if URL uses HTTPS, lack of HTTPS is a red flag

def has_https(url: str) -> int:
    return 1 if url.lower().startswith("https://") else 0

#Number of suspicious keywords in URL

def suspicious_words(url: str) -> int:
    u = url.lower()
    return sum(word in u for word in SUSPICIOUS_KEYWORDS)

#Check for many subdomains, more subdomains can be phisphing

def many_subdomains(url: str) -> int:
    parsed = urlparse(url)
    hostname = parsed.netloc
    return 1 if hostname.count('.') >= 3 else 0

#Check if TLD is in a known list of suspicious TLDs

def suspicious_tld(url: str) -> int:
    ext = tldextract.extract(url)
    return 1 if ext.suffix in TLD_PHISH else 0

#Measure Levenshtein distance from the URL's domain to known brand domains

def levenshtein_to_brands(domain: str) -> int:
    scores = [Levenshtein.distance(domain, brand) for brand in BRAND_DOMAINS]
    return min(scores) if scores else 999

#Main exctract function
#Extract all features into single numerical array for the ML model
#Converts URL into a numeric feature vector 

def extract_features(url: str) -> np.ndarray:
    ext = tldextract.extract(url)
    domain = (ext.domain + "." + ext.suffix).strip(".") if ext.suffix else ext.domain

#Build feature list

    feats = [
        contains_ip(url),
        url_length(url),
        count_dots(url),
        count_special_chars(url),
        has_https(url),
        suspicious_words(url),
        many_subdomains(url),
        suspicious_tld(url),
        levenshtein_to_brands(domain),
    ]
#Convert to numpy array of floats for the ML model
    return np.array(feats, dtype=float)

#Synthetic dataset generation
#Generates fake phishing and legetimate URLs for training the ML model

LEGIT_DOMAINS = [
    "google.com", "paypal.com", "amazon.com", "bankofamerica.com",
    "facebook.com", "apple.com", "microsoft.com", "github.com",
    "wikipedia.org", "stackoverflow.com"
]

#Suspicous TLDs often used in phishing
TLD_PHISH = ["ru", "cn", "top", "xyz", "info", "click", "live", "xin", "help", "bond", "win", "cfd"]
#Commons paths found in real domains
PATHS_LEGIT = ["", "/about", "/pricing", "/docs", "/help", "/support"]
#Common paths used in phishing attempts
PATHS_PHISH = ["/login", "/verify", "/secure", "/account/verify", "/update", "/confirm"]

#Function to create a typo version of a donmain

def typo_domain(domain: str) -> str:
    swaps = {"o": "0", "l": "1", "i": "1", "a": "@"}
    base, _, tld = domain.partition(".")
    if not base:
        return domain
    idx = random.randrange(len(base))   #Pick a random letter in the domain to swap
    ch = base[idx].lower()
    repl = swaps.get(ch, ch)
    base2 = base[:idx] + repl + base[idx+1:]
    return base2 + ("." + tld if tld else "")

#Generate a random legitimate URL using known domains and paths

def make_legit_url() -> str:
    d = random.choice(LEGIT_DOMAINS)
    scheme = random.choice(["https://", "https://", "http://"])  #Bias to https
    path = random.choice(PATHS_LEGIT)
    return f"{scheme}{d}{path}"

#Generate a random phishing URL using different patterns

def make_phish_url() -> str:
    pattern = random.choice(["typo", "subdomain", "ip", "keyword_path"])
    brand = random.choice(LEGIT_DOMAINS)
#Pattern 1: IP address instead of domain
    if pattern == "ip":
        ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
        path = random.choice(PATHS_PHISH)
        return f"http://{ip}{path}"
#Pattern 2: Typosquatting by swapping letters in brand domain
    if pattern == "typo":
        d = typo_domain(brand)
        tld = random.choice(TLD_PHISH)
        base = d.split(".")[0]
        return f"http://{base}.{tld}{random.choice(PATHS_PHISH)}"
#Pattern 3: Brand buried in subdomain with fake domain and suspicous TLD
    if pattern == "subdomain":
        tld = random.choice(TLD_PHISH)
        host = f"{brand.split('.')[0]}-secure-login.verify-account.{random.choice(['example', 'service', 'auth'])}.{tld}"
        return f"http://{host}{random.choice(PATHS_PHISH)}"
#Pattern 4: Using suspicious keywords in path with fake domain and TLD
    tld = random.choice(TLD_PHISH)
    base = brand.split(".")[0]
    host = f"{base}.{tld}"
    kw = random.choice(SUSPICIOUS_KEYWORDS)
    special = random.choice(["@", "-", "_", "#", "%"])
    return f"http://{host}/{kw}{special}{random.choice(PATHS_PHISH)}"

#Build dataset of phishing and legitimate URLs by generating synthetic examples

def build_synthetic_dataset(n_legit=800, n_phish=800, seed=42):
    random.seed(seed)
    urls = []
    labels = []
#Generate legitimate URLs
    for _ in range(n_legit):
        urls.append(make_legit_url())
        labels.append(0)
#Generate phishing URLs
    for _ in range(n_phish):
        urls.append(make_phish_url())
        labels.append(1)

#Shuffle dataset to mix

    idx = list(range(len(urls)))
    random.shuffle(idx)
    urls = [urls[i] for i in idx]
    labels = [labels[i] for i in idx]

#Convert URLs to feature arrays using the extract_features function

    X = np.array([extract_features(u) for u in urls], dtype=float)
    y = np.array(labels, dtype=int)
    return X, y

#Train the model on the synthetic dataset

MODEL_DIR = "model"
MODEL_PATH = os.path.join(MODEL_DIR, "url_model.pkl")

#Train machine learning model and save it to disk

def train_and_save_model():
    X, y = build_synthetic_dataset()

#Split dataset into training and testing stes

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
#Random Forest Classifier and train model
    
    model = RandomForestClassifier(n_estimators=300, random_state=42)
    model.fit(X_train, y_train)

 #Evluate model accuracy on test set and print results

    acc = model.score(X_test, y_test)
    print(f"Model accuracy (synthetic URLs): {acc:.4f}")
    print(f"Samples: {X.shape[0]}, Features: {X.shape[1]}")
    print(f"Model accuracy: {acc*100:.2f}%")

#Ensure model directory exists and save the trained model using pickle

    os.makedirs(MODEL_DIR, exist_ok=True)
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)
    print(f"Saved model to: {MODEL_PATH}")

#Load existing model from disk, or train a new one

def load_model():
    if not os.path.exists(MODEL_PATH):
        print("No saved model found. Training now...")
        train_and_save_model()
    with open(MODEL_PATH, "rb") as f:
        return pickle.load(f)

#URL checking
#Generate human readable warning flags

def heuristic_flags(url: str) -> list[str]:
    flags = []
    if contains_ip(url):
        flags.append("URL contains an IP address")
    if not has_https(url):
        flags.append("Not using HTTPS")
    if suspicious_words(url) > 0:
        flags.append("Contains suspicious keywords")
    if count_special_chars(url):
        flags.append("Contains special characters")
    if many_subdomains(url):
        flags.append("Contains many subdomains")
    if suspicious_tld(url):
        flags.append("Uses a suspicious TLD")
#Domain similarity check
    ext = tldextract.extract(url)
    domain = (ext.domain + "." + ext.suffix).strip(".") if ext.suffix else ext.domain
    if domain:
        dist = levenshtein_to_brands(domain)
        if dist <= 4 and domain not in BRAND_DOMAINS:
            flags.append("Looks like a typosquat of a known brand")
    return flags

#Run the trained model on a user inputed URL

def check_url(model, url: str):
    feats = extract_features(url).reshape(1, -1)
#Predict phishing probability using the trained model
    prob = model.predict_proba(feats)[0][1]

    print(f"\nURL: {url}")
    print(f"Phishing probability: {prob:.2%}")
#Display heuristic flags for URL and give user warnings
    flags = heuristic_flags(url)
    if flags:
        print("Heuristic flags:")
        for f in flags:
            print(f" - {f}")

    display_prob = round(prob, 2)
    percent = prob * 100
#Print messages based on the predicted probability of phishing
    if percent >= 95:
        print("🚨 ALERT: This URL is highly likely PHISHING")
    elif percent >= 60:
        print("⚠️ WARNING: This URL is likely PHISHING")
    elif percent >= 31:
        print("⚠️ Suspicious: This URL shows several phishing indicators")
    elif percent >= 4:
        print("🔎 Slight Risk: This URL has minor suspicious patterns")
    elif percent >= 1:
        print("ℹ️ Low Risk: This URL appears mostly safe but has small anomalies")
    else:
        print("✓ URL appears legitimate")

#---------
#Main loop 
#---------

if __name__ == "__main__":
#Load or train the model
    model = load_model()
#Allow user to input URLs and check them until they choose not to
    while True:
        user_url = input("\nEnter URL (or 'retrain' / 'quit'): ").strip()
        if user_url.lower() == "quit":
#Exit program is user types quit          
            break
#Retrain model if user types retrain, then load the new model        
        if user_url.lower() == "retrain":
            train_and_save_model()
            model = load_model()
            continue
#Skip empty input
        if not user_url:
            continue
#Analyze user inputed URL        
        check_url(model, user_url)