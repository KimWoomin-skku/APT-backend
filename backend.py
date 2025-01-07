from flask import Flask, jsonify
import requests
import os
import pandas as pd
import threading
import schedule
import time
import re
import base64
from langchain_google_genai import GoogleGenerativeAI, GoogleGenerativeAIEmbeddings
from langchain.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_core.runnables import RunnablePassthrough
from langchain_community.vectorstores import FAISS
from dotenv import load_dotenv
from flask_cors import CORS

load_dotenv()

app = Flask(__name__)
CORS(app) 

url = os.getenv("REPOSITORY_API")
token = os.getenv("GITHUB_TOKEN")
gemini_api_key = os.getenv("GOOGLE_API_KEY")
LLM_MODEL = "gemini-1.5-flash-latest"
EMBEDDING_MODEL = 'models/embedding-001'

EXCEL_FILE_PATH = "APT MAP Data.xlsx"

last_commit_time = None
existing_links = []
new_links_added = []

def load_general_prompt():
    prompt = """You are an experienced security engineer analyzing the security articles describing cases of APT attacks. \n    You need to answer the questions in the scope of the provided file as precise, accurate and short as possible.\n    For each question just give me the answers straight without additional explanation of it. \n    If the information is not mentioned answer with \"Not mentioned\". \n    Given below are the contents of the file and question of the user.\n    context = {context}\n    question = {question}\n    """
    return ChatPromptTemplate.from_template(prompt)

def load_timeline_prompt():
    prompt = """
    You are an experienced security engineer analyzing attack timelines. Use the provided timestamps to determine:
    - The start date of the attack
    - The end date of the attack
    - The total duration of the attack in days.

    Some timestamps may be relative (e.g., "two weeks ago"). Please interpret these based on the release date of the information by assuming that release data is today.
    In case if either one or all of dates are empty, answer with "No information".
    Timestamps: {timestamps}
    Release Date: {releaseDate}

    Respond only with:
    - Start Date: [start_date]
    - End Date: [end_date]
    - Total Duration: [duration_in_days]
    """
    return ChatPromptTemplate.from_template(prompt)

def load_llm():
    return GoogleGenerativeAI(
        model=LLM_MODEL,
        api_key=gemini_api_key
    )

def load_knowledge_base(article):
    embeddings = GoogleGenerativeAIEmbeddings(model=EMBEDDING_MODEL, api_key=gemini_api_key)
    db_path = f'vectorstoreWithImagesGoogleEmb/db_faiss_{article}'
    return FAISS.load_local(db_path, embeddings, allow_dangerous_deserialization=True)

def extract_links(content):
    # 링크와 날짜 추출을 위한 패턴
    pattern = re.compile(r'\* ([A-Za-z]+\s\d{1,2}) - \[.*?\]\((https?://[^\s)]+)\)')
    matches = pattern.findall(content)  # 전체 텍스트에서 일괄 추출

    # 연도 초기화
    year_pattern = re.compile(r'## (\d{4})')
    current_year = None

    # 첫 번째 연도 찾기
    year_match = year_pattern.search(content)
    if year_match:
        current_year = year_match.group(1)

    links = []  # 링크 저장용 리스트

    # 링크 추가
    for month_day, url in matches:
        if current_year:  # 연도가 있는 경우 날짜 조합
            formatted_date = f"{current_year}-{month_day.replace(' ', '-')}"
            links.append((formatted_date, url))

    return links



def extract_cve_using_ioc_parser(text):
    try:
        url = "https://api.iocparser.com/raw"
        headers = {'Content-Type': 'text/plain'}
        response = requests.post(url, headers=headers, data=text)
        if response.status_code == 200:
            data = response.json().get('data', {})
            return data.get('CVE', [])
        else:
            print(f"Failed to retrieve CVE data: {response.status_code}")
            return []
    except Exception as e:
        print(f"Error extracting CVE using IOC Parser: {e}")
        return []

def check_readme_update():
    global last_commit_time, existing_links

    headers = {"Authorization": f"token {token}"}
    response = requests.get(url, headers=headers)

    if response.status_code != 200:
        print(f"Failed to retrieve data: {response.status_code}")
        return

    data = response.json()
    new_commit_time = data['sha']
    new_content = base64.b64decode(data['content']).decode('utf-8')

    if last_commit_time is None:
        last_commit_time = new_commit_time
        existing_links = extract_links(new_content)
        print("Initial links loaded.")
        return

    if last_commit_time == new_commit_time:
        print("No update detected.")
        return

    print(f"Update detected. New commit SHA: {new_commit_time}")
    new_links = extract_links(new_content)
    added_links = [link for link in new_links if link not in existing_links]

    if added_links:
        print(f"New links found: {added_links}")
        process_links(added_links)
        existing_links = new_links 
    else:
        print("No new links to process.")

    last_commit_time = new_commit_time 

def process_links(links):
    llm = load_llm()
    general_prompt = load_general_prompt()
    timeline_prompt = load_timeline_prompt()

    if os.path.exists(EXCEL_FILE_PATH):
        df = pd.read_excel(EXCEL_FILE_PATH)
    else:
        df = pd.DataFrame(columns=["Date", "Download Url", "CVE", "Zero-Day", "Threat Actor", 
                                   "Threat Country", "Victims", "InitialVector", "Malware", 
                                   "Timeline", "Duration", "Start Date", "End Date", "Target Sectors"])

    existing_urls = set(df['Download Url'].dropna()) if not df.empty else set()

    for link in links:
        # 언패킹 오류 수정
        link_date, link_url = link

        if link_url in existing_urls:
            print(f"Skipping duplicate URL: {link_url}")
            continue

        try:
            # 데이터 처리
            response = requests.get(link_url)
            if response.status_code == 200:
                text = response.text
                cve_data = extract_cve_using_ioc_parser(text)
                cve_list = ', '.join(cve_data)
            else:
                cve_list = "Error retrieving document"

            # 질문 응답 처리
            answers = []
            for idx, question in enumerate(questions):
                try:
                    if idx == 6:  # 타임라인 질문 처리
                        response = llm.invoke(
                            timeline_prompt.format_prompt(timestamps=f"Document at {link_url}", releaseDate=link_date)
                        )
                        # 날짜 예외 처리
                        start_date, end_date, duration = "Not specified", "Not specified", "Not specified"
                        if "," in response:
                            parts = response.split(', ')
                            if len(parts) == 3:
                                start_date, end_date, duration = parts
                    else:
                        response = llm.invoke(
                            general_prompt.format_prompt(context=f"Document at {link_url}", question=question)
                        )
                    answers.append(response)
                except Exception as e:
                    print(f"Error processing question '{question}': {e}")
                    answers.append("Error")

            # 결과 저장
            df = pd.concat(
                [df, pd.DataFrame({
                    "Date": [link_date],
                    "Download Url": [link_url],
                    "CVE": [cve_list],
                    "Zero-Day": [answers[0]],
                    "Threat Actor": [answers[1]],
                    "Threat Country": [answers[2]],
                    "Victims": [answers[3]],
                    "InitialVector": [answers[4]],
                    "Malware": [answers[5]],
                    "Timeline": [answers[6]],
                    "Duration": [duration],
                    "Start Date": [start_date],
                    "End Date": [end_date],
                    "Target Sectors": [answers[7]]
                })],
                ignore_index=True
            )
            existing_urls.add(link_url)

        except Exception as e:
            print(f"Failed to process link {link_url}: {e}")

    df.to_excel(EXCEL_FILE_PATH, index=False)

def run_scheduler():
    schedule.every().monday.at("00:00").do(check_readme_update)

    while True:
        schedule.run_pending()
        time.sleep(1)

if not hasattr(run_scheduler, "initialized"):
    scheduler_thread = threading.Thread(target=run_scheduler)
    scheduler_thread.daemon = True
    scheduler_thread.start()
    run_scheduler.initialized = True

@app.route('/')
def home():
    return "Welcome to the README update checker!"

@app.route('/get-data', methods=['GET'])
def get_data():
    return jsonify({"message": f"Excel file available at {EXCEL_FILE_PATH}"})

@app.route('/get-apt-data', methods=['GET'])
def get_apt_data():
    try:
        df = pd.read_excel(EXCEL_FILE_PATH)
        
        df = df.fillna('N/A')
        
        if 'Zero-Day' in df.columns:
            df['Zero-Day'] = df['Zero-Day'].apply(
                lambda x: True if x == 1 else (False if x == 0 else x)
            )
        
        data = df.to_dict(orient='records')
        return jsonify(data), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)), debug=True, use_reloader=True)

