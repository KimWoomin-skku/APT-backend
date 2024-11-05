import requests
import schedule
import time
import base64
import re
from dotenv import load_dotenv
import os

# .env 파일 로드
load_dotenv()

# GitHub API URL 및 Personal Access Token
url = "https://api.github.com/repos/xininny/APT_CyberCriminal_Campagin_Collections/contents/README.md"
token = os.getenv("GITHUB_TOKEN")  # .env에서 불러온 토큰 사용

last_commit_time = None
existing_links = []

def extract_links(content):
    pattern = re.compile(r'- (\w+ \d+) - \[(.*?)\]\((.*?)\)')
    links = pattern.findall(content)
    return links  # [(날짜, 텍스트, URL), ...]

def check_readme_update():
    global last_commit_time, existing_links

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
            existing_links = new_links
        else:
            print("No new links added.")

        last_commit_time = new_commit_time
    else:
        print("No update.")

schedule.every(10).seconds.do(check_readme_update)

print("Checking README update started")

while True:
    schedule.run_pending()
    time.sleep(1)
