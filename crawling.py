from flask import Flask, jsonify
import requests
import schedule
import time
import base64
import re
from dotenv import load_dotenv
import os
import threading

load_dotenv()

app = Flask(__name__)

url = os.getenv("REPOSITORY_API")
token = os.getenv("GITHUB_TOKEN")

last_commit_time = None
existing_links = []
new_links_added = [] 

def extract_links(content):
    pattern = re.compile(r'- (\w+ \d+) - \[(.*?)\]\((.*?)\)')
    links = pattern.findall(content)
    return links

def check_readme_update():
    global last_commit_time, existing_links, new_links_added

    headers = {"Authorization": f"token {token}"}
    response = requests.get(url, headers=headers)
    
    if response.status_code == 200:
        data = response.json()
    else:
        print("Failed to retrieve data:", response.status_code)
        return

    new_commit_time = data['sha']
    new_content = base64.b64decode(data['content']).decode('utf-8')

    if last_commit_time is None:
        last_commit_time = new_commit_time
        existing_links = extract_links(new_content)
        print("Initial check complete: Checking for updates.")
    elif last_commit_time != new_commit_time:
        new_links = extract_links(new_content)
        added_links = [link for link in new_links if link not in existing_links]

        if added_links:
            print("New links added:")
            for link in added_links:
                print(f"{link[0]} - [{link[1]}]({link[2]})")
            new_links_added = added_links 
            existing_links = new_links
        else:
            print("No new links added.")
        last_commit_time = new_commit_time
    else:
        print("No update.")

def run_scheduler():
    schedule.every(10).seconds.do(check_readme_update)
    while True:
        schedule.run_pending()
        time.sleep(1)

scheduler_thread = threading.Thread(target=run_scheduler)
scheduler_thread.daemon = True
scheduler_thread.start()

@app.route('/')
def home():
    return "Welcome to the README update checker!"

@app.route('/new-links')
def get_new_links():
    """새로 추가된 링크 목록을 JSON으로 반환"""
    return jsonify(new_links_added)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
