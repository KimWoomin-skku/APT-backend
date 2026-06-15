from flask import Flask, jsonify, request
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
ENTRY_COLUMNS = [
    "Date",
    "Download Url",
    "Source",
    "CVE",
    "Zero-Day",
    "Threat Actor",
    "Threat Country",
    "Victims",
    "New Start Date",
    "New End Date",
    "Duration",
    "AttackVector",
    "Malware",
    "Target Sectors",
]
REQUIRED_ENTRY_COLUMNS = {"Date"}
TIMELINE_QUESTION_INDEX = 6
AUTOMATION_QUESTIONS = [
    "Was a zero-day vulnerability used in this attack? Answer with TRUE or FALSE.",
    "What is the name of the threat actor group?",
    "Which country is the threat actor attributed to?",
    "Which countries, organizations, or groups were targeted?",
    "What are the initial attack vectors described in this report?",
    "Which specific malware, tool names, or software frameworks are used in this attack?",
    "Identify the start date, end date, and total duration of the attack timeline.",
    "Identify the targeted sectors in this document.",
]

last_commit_time = None
existing_links = []
new_links_added = []

excel_lock = threading.Lock()


def read_apt_dataframe():
    if os.path.exists(EXCEL_FILE_PATH):
        df = pd.read_excel(EXCEL_FILE_PATH)
    else:
        df = pd.DataFrame(columns=ENTRY_COLUMNS)

    for column in ENTRY_COLUMNS:
        if column not in df.columns:
            df[column] = ""

    ordered_columns = ENTRY_COLUMNS + [column for column in df.columns if column not in ENTRY_COLUMNS]
    return df[ordered_columns]


def write_apt_dataframe(df):
    df.to_excel(EXCEL_FILE_PATH, index=False)


def normalize_cell(value):
    if pd.isna(value):
        return ""
    if hasattr(value, "strftime"):
        return value.strftime("%Y-%m-%d")
    return value


def dataframe_to_records(df, include_id=False):
    normalized_df = df.apply(lambda column: column.map(normalize_cell))
    records = normalized_df.to_dict(orient="records")
    if include_id:
        for index, record in enumerate(records):
            record["id"] = str(index)
    return records


def get_entry_index(entry_id, df):
    try:
        index = int(entry_id)
    except (TypeError, ValueError):
        return None

    if index < 0 or index >= len(df):
        return None
    return index


def validate_entry_payload(payload, partial=False):
    if not isinstance(payload, dict):
        return None, "Request body must be a JSON object."

    allowed_columns = set(ENTRY_COLUMNS)
    unknown_columns = [column for column in payload.keys() if column not in allowed_columns]
    if unknown_columns:
        return None, f"Unknown columns: {', '.join(unknown_columns)}"

    cleaned = {}
    for column in ENTRY_COLUMNS:
        if column in payload:
            value = payload[column]
            if column in REQUIRED_ENTRY_COLUMNS:
                cleaned[column] = "" if value is None else str(value).strip()
            else:
                cleaned[column] = "N/A" if value is None or str(value).strip() == "" else value
        elif not partial:
            cleaned[column] = "N/A" if column not in REQUIRED_ENTRY_COLUMNS else ""

    date_value = cleaned.get("Date")
    if not partial or date_value:
        if not date_value:
            return None, "Date is required."
        parsed_date = pd.to_datetime(date_value, errors="coerce")
        if pd.isna(parsed_date):
            return None, "Date must be a valid date."
        cleaned["Date"] = parsed_date.strftime("%Y-%m-%d")

    return cleaned, None


def validate_delete_admin(payload):
    expected_token = os.getenv("DELETE_ADMIN_TOKEN") or os.getenv("ADMIN_API_KEY")
    if not expected_token:
        return jsonify({"error": "Delete admin token is not configured on the backend."}), 403

    provided_token = payload.get("adminToken") or request.headers.get("X-Delete-Admin-Token", "")
    if provided_token != expected_token:
        return jsonify({"error": "A valid admin token is required to delete entries."}), 401

    return None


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

def llm_response_text(response):
    return response.content if hasattr(response, "content") else str(response)

def parse_timeline_response(response_text):
    text = llm_response_text(response_text)

    def extract_value(label):
        match = re.search(rf"{label}:\s*(.+)", text, re.IGNORECASE)
        return match.group(1).strip() if match else "Not specified"

    return {
        "start_date": extract_value("Start Date"),
        "end_date": extract_value("End Date"),
        "duration": extract_value("Total Duration"),
    }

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

    df = read_apt_dataframe()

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
            start_date, end_date, duration = "Not specified", "Not specified", "Not specified"
            for idx, question in enumerate(AUTOMATION_QUESTIONS):
                try:
                    if idx == TIMELINE_QUESTION_INDEX:
                        raw_response = llm.invoke(
                            timeline_prompt.format_prompt(timestamps=text, releaseDate=link_date)
                        )
                        response = llm_response_text(raw_response)
                        timeline = parse_timeline_response(response)
                        start_date = timeline["start_date"]
                        end_date = timeline["end_date"]
                        duration = timeline["duration"]
                    else:
                        raw_response = llm.invoke(
                            general_prompt.format_prompt(context=text, question=question)
                        )
                        response = llm_response_text(raw_response)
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
                    "AttackVector": [answers[4]],
                    "Malware": [answers[5]],
                    "Timeline": [answers[6]],
                    "Duration": [duration],
                    "New Start Date": [start_date],
                    "New End Date": [end_date],
                    "Target Sectors": [answers[7]]
                })],
                ignore_index=True
            )
            existing_urls.add(link_url)

        except Exception as e:
            print(f"Failed to process link {link_url}: {e}")

    with excel_lock:
        write_apt_dataframe(df)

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

@app.route('/get-apt-data', methods=['GET', 'POST', 'PUT', 'DELETE'])
def get_apt_data():
    try:
        if request.method == 'GET':
            with excel_lock:
                df = read_apt_dataframe()

            df = df.fillna('N/A')

            if 'Zero-Day' in df.columns:
                df['Zero-Day'] = df['Zero-Day'].apply(
                    lambda x: True if x == 1 else (False if x == 0 else x)
                )

            data = dataframe_to_records(df)
            return jsonify(data), 200

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Request body must be a JSON object."}), 400

        if request.method == 'POST':
            entry_payload = payload.get("entry", payload)
            entry, error = validate_entry_payload(entry_payload)
            if error:
                return jsonify({"error": error}), 400

            with excel_lock:
                df = read_apt_dataframe()
                df = pd.concat([df, pd.DataFrame([entry], columns=ENTRY_COLUMNS)], ignore_index=True)
                write_apt_dataframe(df)
                created_entry = dataframe_to_records(df.tail(1), include_id=True)[0]
                created_entry["id"] = str(len(df) - 1)

            return jsonify(created_entry), 201

        entry_id = payload.get("id")

        if request.method == 'PUT':
            entry_payload = payload.get("entry", {key: value for key, value in payload.items() if key != "id"})
            entry, error = validate_entry_payload(entry_payload, partial=True)
            if error:
                return jsonify({"error": error}), 400

            with excel_lock:
                df = read_apt_dataframe()
                index = get_entry_index(entry_id, df)
                if index is None:
                    return jsonify({"error": "Entry not found."}), 404

                for column, value in entry.items():
                    df.at[index, column] = value

                write_apt_dataframe(df)
                updated_entry = dataframe_to_records(df.iloc[[index]], include_id=True)[0]
                updated_entry["id"] = str(index)

            return jsonify(updated_entry), 200

        if request.method == 'DELETE':
            admin_error = validate_delete_admin(payload)
            if admin_error is not None:
                return admin_error

            with excel_lock:
                df = read_apt_dataframe()
                index = get_entry_index(entry_id, df)
                if index is None:
                    return jsonify({"error": "Entry not found."}), 404

                df = df.drop(index=index).reset_index(drop=True)
                write_apt_dataframe(df)

            return jsonify({"message": "Entry deleted."}), 200

        return jsonify({"error": "Method not allowed."}), 405
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)), debug=True, use_reloader=True)

