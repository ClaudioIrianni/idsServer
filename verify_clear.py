import urllib.request
import json
import time

def post_json(url, data):
    data_bytes = json.dumps(data).encode('utf-8')
    req = urllib.request.Request(
        url, 
        data=data_bytes, 
        headers={'Content-Type': 'application/json'}
    )
    with urllib.request.urlopen(req) as response:
        return response.read().decode('utf-8')

def get_json(url):
    with urllib.request.urlopen(url) as response:
        return response.read().decode('utf-8')

try:
    print("1. Starting IDS...")
    post_json('http://localhost:5000/api/start', {})
    time.sleep(2) # Let it run for a bit
    
    print("2. Checking stats (should be running)...")
    stats_running = json.loads(get_json('http://localhost:5000/api/stats'))
    print(f"Stats while running: {stats_running}")
    
    # We expect some values or at least start_time to be set
    if not stats_running.get('start_time'):
         print("WARNING: start_time not set while running?")

    print("3. Stopping IDS...")
    response = post_json('http://localhost:5000/api/stop', {})
    print(f"Stop response: {response}")
    time.sleep(1) # Wait for cleanup
    
    print("4. Checking stats after stop (should be cleared)...")
    stats_stopped = json.loads(get_json('http://localhost:5000/api/stats'))
    print(f"Stats after stop: {stats_stopped}")

    # Verification criteria
    if stats_stopped['packets_analyzed'] == 0 and \
       stats_stopped['threats_detected'] == 0 and \
       stats_stopped['start_time'] is None:
        print("VERIFICATION SUCCESS: Stats were cleared.")
    else:
        print("VERIFICATION FAILED: Stats were NOT cleared.")
        exit(1)

except Exception as e:
    print(f"Error: {e}")
    exit(1)
