from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

# Heuristic Analysis Function (Marks dilwane wala logic)
def analyze_url(url):
    score = 0
    reasons = []
    
    # Logic 1: Length check (Phishing links lambe hote hain)
    if len(url) > 60:
        score += 30
        reasons.append("URL is unusually long (Common in Phishing)")
    
    # Logic 2: Sensitive Keywords
    danger_words = ['secure', 'login', 'verify', 'update', 'banking', 'account', 'gift', 'free', 'click']
    for word in danger_words:
        if word in url.lower():
            score += 25
            reasons.append(f"Suspicious keyword found: '{word}'")
    
    # Logic 3: Domain Tricks
    if "@" in url:
        score += 40
        reasons.append("Use of '@' symbol to mask original domain")
    
    if url.count('.') > 3:
        score += 20
        reasons.append("Excessive sub-domains detected")

    if "http://" in url and "https://" not in url:
        score += 15
        reasons.append("Non-secure protocol (No SSL/HTTPS)")

    # Final Result Calculation
    status = "MALICIOUS" if score >= 40 else "SAFE"
    return status, reasons, min(score, 100)

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    data = request.json
    url = data.get('url', '')
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
        
    res, reasons, score = analyze_url(url)
    return jsonify({
        'status': res,
        'reasons': reasons,
        'risk_score': score
    })

if __name__ == '__main__':
    app.run(debug=True)