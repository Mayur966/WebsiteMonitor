
from flask import Flask, render_template_string, request
import ssl
import socket
from datetime import datetime
import hashlib
import os
import time
import subprocess
import platform
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options
import requests  


app = Flask(__name__)


HASH_STORAGE_DIR = "hashes"
SSL_EXPIRY_WARNING_DAYS = 30
REQUEST_TIMEOUT = 10


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Website Integrity & Network Monitor</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        body { font-family: 'Inter', sans-serif; }
        .status-ok { color: #22c55e; } /* green-500 */
        .status-warn { color: #f59e0b; } /* amber-500 */
        .status-error { color: #ef4444; } /* red-500 */
        pre { white-space: pre-wrap; word-wrap: break-word; }
        /* Simple CSS for the loader */
        .loader {
            border: 4px solid #f3f3f3; /* Light grey */
            border-top: 4px solid #4f46e5; /* Indigo */
            border-radius: 50%;
            width: 40px;
            height: 40px;
            animation: spin 1s linear infinite;
        }
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
    </style>
</head>
<body class="bg-gray-100 text-gray-800">
    <div class="container mx-auto p-4 md:p-8">
        <header class="text-center mb-8">
            <h1 class="text-3xl md:text-4xl font-bold text-gray-900">Website Integrity & Network Monitor</h1>
            <p class="text-md text-gray-600 mt-2">Enter a website URL for a health check or network trace.</p>
        </header>

        <!-- Input Form -->
        <div class="max-w-2xl mx-auto bg-white rounded-lg shadow-md p-6 mb-8">
            <form id="monitor-form" method="POST" action="/">
                <label for="website_url" class="block text-sm font-medium text-gray-700">Website URL</label>
                <div class="mt-1 flex flex-col sm:flex-row">
                    <input type="text" name="website_url" id="website_url" class="flex-1 block w-full rounded-md sm:rounded-none sm:rounded-l-md border-gray-300 focus:ring-indigo-500 focus:border-indigo-500 px-3 py-2" placeholder="e.g., codeforces.com" required>
                    <div class="mt-2 sm:mt-0 flex space-x-2">
                        <button type="submit" name="action" value="check" class="w-full sm:w-auto inline-flex justify-center items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-indigo-600 hover:bg-indigo-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500">
                            Health Check
                        </button>
                        <button type="submit" name="action" value="trace" class="w-full sm:w-auto inline-flex justify-center items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-purple-600 hover:bg-purple-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-purple-500">
                            Trace Route
                        </button>
                    </div>
                </div>
            </form>
        </div>
        
        <!-- Loading Spinner (Initially hidden) -->
        <div id="loader" class="hidden flex justify-center items-center my-8">
            <div class="loader"></div>
            <p class="ml-4 text-gray-600">Please wait, processing your request...</p>
        </div>

        <!-- Results Container -->
        <div id="results-container">
            <!-- Health Check Results -->
            {% if health_result %}
            <div class="max-w-2xl mx-auto mb-8">
                <div class="bg-white rounded-lg shadow-md p-6 border-l-4 {{ health_result.border_color }}">
                    <h2 class="text-xl font-semibold truncate mb-4">{{ health_result.url }}</h2>
                    <div class="flex items-center mb-2"><span class="font-bold w-32">Status:</span><span class="{{ health_result.status.color }}">{{ health_result.status.text }}</span></div>
                    <div class="flex items-center mb-2"><span class="font-bold w-32">Response Time:</span><span class="{{ health_result.response_time.color }}">{{ health_result.response_time.text }}</span></div>
                    <div class="flex items-center mb-2"><span class="font-bold w-32">SSL Status:</span><span class="{{ health_result.ssl.color }}">{{ health_result.ssl.text }}</span></div>
                    <div class="flex items-center"><span class="font-bold w-32">Integrity:</span><span class="{{ health_result.integrity.color }}">{{ health_result.integrity.text }}</span></div>
                    {% if health_result.method %}
                    <p class="text-xs text-gray-400 mt-4">Check Method: {{ health_result.method }}</p>
                    {% endif %}
                </div>
                <p class="text-center text-xs text-gray-500 mt-2">Health check complete at: {{ last_updated }}</p>
            </div>
            {% endif %}

            <!-- Traceroute Results -->
            {% if trace_result %}
            <div class="max-w-2xl mx-auto">
                <div class="bg-white rounded-lg shadow-md p-6">
                    <h2 class="text-xl font-semibold mb-4">Traceroute for {{ trace_result.hostname }}</h2>
                    <div class="bg-gray-900 text-white font-mono text-sm p-4 rounded-md overflow-x-auto">
                        <pre>{{ trace_result.output }}</pre>
                    </div>
                </div>
                <p class="text-center text-xs text-gray-500 mt-2">Traceroute complete at: {{ last_updated }}</p>
            </div>
            {% endif %}
        </div>

    </div>

    <!-- JavaScript to handle loading state -->
    <script>
        document.getElementById('monitor-form').addEventListener('submit', function() {
            document.getElementById('results-container').style.display = 'none';
            document.getElementById('loader').classList.remove('hidden');
            document.getElementById('loader').classList.add('flex');
        });
    </script>
</body>
</html>
"""


def get_website_status_hybrid(url):
    """
    Tries a fast check first, and falls back to Selenium if blocked.
    """
   
    fast_result = get_website_status_fast(url)
   
    if 'blocked' in fast_result and fast_result['blocked']:
        print("Fast check blocked. Falling back to Selenium...")
        # If blocked, use the powerful (but slower) Selenium method
        selenium_result = get_website_status_selenium(url)
        selenium_result['method'] = 'Selenium (Fallback)'
        return selenium_result
    else:
    
        fast_result['method'] = 'Fast Check'
        return fast_result


def get_website_status_fast(url):
    result = {
        'url': url, 'status': {'text': 'Offline', 'color': 'status-error'},
        'response_time': {'text': 'N/A', 'color': ''}, 'ssl': {'text': 'N/A', 'color': ''},
        'integrity': {'text': 'N/A', 'color': ''}, 'border_color': 'border-red-500', 'blocked': False
    }
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'}
    
    if not url.startswith(('http://', 'https://')): url = 'https://' + url
    try:
        start_time = time.time()
        response = requests.get(url, timeout=REQUEST_TIMEOUT, headers=headers)
        end_time = time.time()
        response_time_ms = round((end_time - start_time) * 1000)
        
 
        if 400 <= response.status_code < 500:
            result['blocked'] = True
            result['status']['text'] = f'Blocked ({response.status_code})'
            return result

        if response.ok:
            result['status'] = {'text': f'Online ({response.status_code})', 'color': 'status-ok'}
            result['response_time'] = {'text': f'{response_time_ms} ms', 'color': 'status-ok'}
            result['border_color'] = 'border-green-500'
        else:
            result['status'] = {'text': f'Error ({response.status_code})', 'color': 'status-error'}
            return result
        
        if url.startswith('https://'):
            hostname = url.split('//')[1].split('/')[0]
            result['ssl'] = check_ssl_certificate(hostname)
        else:
            result['ssl'] = {'text': 'Not HTTPS', 'color': 'status-warn'}
        result['integrity'] = check_content_integrity(url, response.content)
        if 'status-warn' in [result['ssl']['color'], result['integrity']['color']]:
            result['border_color'] = 'border-amber-500'
    except requests.exceptions.RequestException:
        result['status']['text'] = 'Offline (Connection Error)'
    return result

def get_website_status_selenium(url):
    result = {
        'url': url, 'status': {'text': 'Offline', 'color': 'status-error'},
        'response_time': {'text': 'N/A', 'color': ''}, 'ssl': {'text': 'N/A', 'color': ''},
        'integrity': {'text': 'N/A', 'color': ''}, 'border_color': 'border-red-500'
    }
    if not url.startswith(('http://', 'https://')): url = 'https://' + url
    chrome_options = Options()
    chrome_options.add_argument("--headless")
    chrome_options.add_argument("--window-size=1920,1080")
    chrome_options.add_argument("--log-level=3")
    webdriver_service = Service("chromedriver.exe")
    driver = None
    try:
        start_time = time.time()
        driver = webdriver.Chrome(service=webdriver_service, options=chrome_options)
        driver.get(url)
        end_time = time.time()
        response_time_ms = round((end_time - start_time) * 1000)
        result['status'] = {'text': 'Online (Loaded)', 'color': 'status-ok'}
        result['response_time'] = {'text': f'{response_time_ms} ms', 'color': 'status-ok'}
        result['border_color'] = 'border-green-500'
        hostname = url.split('//')[1].split('/')[0]
        result['ssl'] = check_ssl_certificate(hostname)
        page_content = driver.page_source.encode('utf-8')
        result['integrity'] = check_content_integrity(url, page_content)
        if 'status-warn' in [result['ssl']['color'], result['integrity']['color']]:
            result['border_color'] = 'border-amber-500'
    except Exception as e:
        result['status']['text'] = f'Failed to load'
        print(f"Error with Selenium: {e}")
    finally:
        if driver: driver.quit()
    return result

def run_traceroute(hostname):
    try:
        current_os = platform.system()
        if current_os == "Windows": command = ["tracert", hostname]
        elif current_os == "Linux" or current_os == "Darwin": command = ["traceroute", hostname]
        else: return {"hostname": hostname, "output": f"Traceroute not supported on this OS: {current_os}"}
        process = subprocess.run(command, capture_output=True, text=True, timeout=120)
        if process.returncode == 0: return {"hostname": hostname, "output": process.stdout}
        else: return {"hostname": hostname, "output": f"Traceroute failed:\n{process.stderr}"}
    except FileNotFoundError: return {"hostname": hostname, "output": "Error: 'traceroute' or 'tracert' command not found."}
    except subprocess.TimeoutExpired: return {"hostname": hostname, "output": "Traceroute timed out after 2 minutes."}
    except Exception as e: return {"hostname": hostname, "output": f"An unexpected error occurred: {e}"}

def check_ssl_certificate(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=REQUEST_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (expiry_date - datetime.now()).days
                if days_left < 0: return {'text': f'Expired {-days_left} days ago', 'color': 'status-error'}
                elif days_left < SSL_EXPIRY_WARNING_DAYS: return {'text': f'Expires in {days_left} days', 'color': 'status-warn'}
                else: return {'text': f'Valid ({days_left} days left)', 'color': 'status-ok'}
    except Exception: return {'text': 'Check Failed', 'color': 'status-error'}

def check_content_integrity(url, content):
    safe_filename = "".join(c for c in url if c.isalnum()) + ".txt"
    hash_file_path = os.path.join(HASH_STORAGE_DIR, safe_filename)
    current_hash = hashlib.sha256(content).hexdigest()
    if not os.path.exists(HASH_STORAGE_DIR): os.makedirs(HASH_STORAGE_DIR)
    if os.path.exists(hash_file_path):
        with open(hash_file_path, 'r') as f: stored_hash = f.read()
        if current_hash == stored_hash: return {'text': 'No Changes', 'color': 'status-ok'}
        else:
            with open(hash_file_path, 'w') as f: f.write(current_hash)
            return {'text': 'Content Changed!', 'color': 'status-warn'}
    else:
        with open(hash_file_path, 'w') as f: f.write(current_hash)
        return {'text': 'Baseline Created', 'color': 'status-ok'}

@app.route('/', methods=['GET', 'POST'])
def index():
    health_result = None
    trace_result = None
    if request.method == 'POST':
        url_to_check = request.form.get('website_url')
        action = request.form.get('action')
        if url_to_check:
            if action == 'check':
                health_result = get_website_status_hybrid(url_to_check)
            elif action == 'trace':
                hostname = url_to_check.split('//')[-1].split('/')[0]
                trace_result = run_traceroute(hostname)
    last_updated_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    return render_template_string(HTML_TEMPLATE, health_result=health_result, trace_result=trace_result, last_updated=last_updated_time)

if __name__ == '__main__':
    print("Starting the Website Integrity & Network Monitor web app...")
    print("Open your browser and go to http://127.0.0.1:5000")
    app.run(debug=True)
