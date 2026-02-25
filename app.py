import os
import time
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv
from utils import (
    analyze_url,
    virus_total_check,
    get_ssl_info,
    get_domain_reputation,
    check_urlhaus,
    check_phishtank,
    compute_risk_score,
    cached_virus_total_check,
    cached_get_ssl_info,
    cached_get_domain_reputation,
    cached_check_urlhaus,
    cached_check_phishtank,
)

load_dotenv()

app = Flask(__name__)
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/check', methods=['POST'])
def api_check():
    data = request.get_json() or {}
    url = data.get('url')
    if not url:
        return jsonify({'error': 'No URL provided'}), 400

    heuristics = analyze_url(url)
    vt_result = None
    if VIRUSTOTAL_API_KEY and VIRUSTOTAL_API_KEY != 'YOUR_API_KEY_HERE':
        try:
            vt_result = cached_virus_total_check(url, VIRUSTOTAL_API_KEY)
        except Exception as e:
            vt_result = {'error': str(e)}

    # additional checks (cached)
    ssl_info = cached_get_ssl_info(url)
    domain_info = cached_get_domain_reputation(url)
    urlhaus = cached_check_urlhaus(url)
    phishtank = None
    PHISHTANK_API_KEY = os.getenv('PHISHTANK_API_KEY')
    try:
        phishtank = cached_check_phishtank(url, PHISHTANK_API_KEY)
    except Exception:
        phishtank = None

    response = {
        'url': url,
        'heuristics': heuristics,
        'virustotal': vt_result,
        'ssl': ssl_info,
        'domain': domain_info,
        'urlhaus': urlhaus,
        'phishtank': phishtank
    }

    try:
        score = compute_risk_score(heuristics, vt_result, urlhaus, phishtank, domain_info, ssl_info)
        response['score'] = score
    except Exception as e:
        response['score_error'] = str(e)
    return jsonify(response)

if __name__ == '__main__':
    app.run(debug=True)
