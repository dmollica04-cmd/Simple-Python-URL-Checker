# Phishing URL Checker

## Overview
This project is a Python program that analyzes URLs and predicts whether they are legitimate or phishing websites. 

## Libraries Used

### Scikit-Learn
Scikit-Learn is used to build and train a machine learning model.  

### Levenshtein
The Levenshtein library measures the similarity between strings.  

### NumPy
NumPy is used to store numerical feature data that is passed into the machine learning model.

### tldextract
tldextract helps extract the domain and suffix from URLs so the program can analyze them more accurately.

### urllib.parse
This library is used to break URLs into components such as hostname and path.

## Features Extracted from URLs
The program analyzes several characteristics of a URL including:

- URL length
- Number of dots
- Special characters
- HTTPS usage
- Suspicious keywords
- Domain similarity to known brands

These features are converted into numerical values and analyzed by the machine learning model.

## How the Program Works

1. A URL is entered by the user
2. The program extracts features from the URL
3. The trained machine learning model analyzes the features
4. The program calculates the probability that the URL is phishing
5. Warning messages and heuristic flags are displayed

