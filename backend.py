from flask import Flask, jsonify, request
import anthropic
import requests
import os
import io
import json
import re
import base64
import uuid
import threading
import schedule
import time
import subprocess
import hashlib
import shutil
from datetime import datetime
import pandas as pd
import openai
from github import Github, GithubException
from langchain_google_genai import GoogleGenerativeAI, GoogleGenerativeAIEmbeddings
from langchain.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_core.runnables import RunnablePassthrough
from langchain_community.vectorstores import FAISS
from dotenv import load_dotenv
from flask_cors import CORS

load_dotenv()


def _find_claude_cli():
    candidates = [
        shutil.which("claude"),
        os.path.expanduser("~/.local/bin/claude"),
        "/usr/local/bin/claude",
        "/usr/bin/claude",
    ]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None

CLAUDE_CLI = _find_claude_cli()

app = Flask(__name__)
CORS(app)

GITHUB_TOKEN = os.environ.get('GITHUB_TOKEN', '')
GITHUB_REPO = os.environ.get('GITHUB_REPO', 'xininny/APT-backend')
GITHUB_EXCEL_PATH = 'APT MAP Data.xlsx'

url = os.getenv("REPOSITORY_API")
token = os.getenv("GITHUB_TOKEN")
gemini_api_key = os.getenv("GOOGLE_API_KEY")
LLM_MODEL = "gemini-1.5-flash-latest"
EMBEDDING_MODEL = 'models/embedding-001'

EXCEL_FILE_PATH = "APT MAP Data.xlsx"
THREAT_COUNTRY_FILE = "Threat Country.xlsx"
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
REQUIRED_ENTRY_COLUMNS = {"Date", "Source", "Download Url"}

ALLOWED_ATTACK_VECTORS = {v.lower(): v for v in [
    "Spear Phishing", "Phishing", "Watering Hole", "Credential Reuse",
    "Social Engineering", "Exploit Vulnerability", "Malicious Documents",
    "Covert Channels", "Drive-by Download", "Removable Media",
    "Website Equipping", "Meta Data Monitoring",
]}

ALLOWED_TARGET_SECTORS = {v.lower(): v for v in [
    "Government and Defense Agencies", "Corporations and Businesses",
    "Education and Research Institutions", "Critical Infrastructure",
    "Financial Institutions", "Individuals", "Media and Entertainment Companies",
    "Non-Governmental Organizations (NGOs) and Nonprofits", "Manufacturing",
    "Energy and Utilities", "Healthcare", "Cloud/IoT Services",
]}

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

_JOBS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".claude_jobs")
os.makedirs(_JOBS_DIR, exist_ok=True)


def _job_path(job_id):
    return os.path.join(_JOBS_DIR, f"{job_id}.json")


def _write_job(job_id, state):
    with open(_job_path(job_id), "w") as f:
        json.dump(state, f)


def _read_job(job_id):
    path = _job_path(job_id)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        return json.load(f)


def load_threat_actor_lookup():
    """Build a dict: normalised_name -> (primary_name, country_code)
    covering both the Threat Actor column and every alias in Other Names."""
    lookup = {}
    try:
        df = pd.read_excel(THREAT_COUNTRY_FILE)
        for _, row in df.iterrows():
            primary = str(row.get("Threat Actor") or "").strip()
            country = str(row.get("Country") or "").strip()
            if not primary or primary.lower() == "nan":
                continue
            country = country if country and country.lower() != "nan" else "N/A"
            lookup[primary.lower()] = (primary, country)

            other = str(row.get("Other Names") or "")
            if other and other.lower() != "nan":
                for alias in other.split(","):
                    alias = alias.strip()
                    if alias:
                        lookup[alias.lower()] = (primary, country)
    except Exception as e:
        print(f"Warning: could not load {THREAT_COUNTRY_FILE}: {e}")
    return lookup


threat_actor_lookup = load_threat_actor_lookup()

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
            entry, error = _normalize_import_entry(entry_payload)
            if error:
                return jsonify({"error": error}), 400

            with excel_lock:
                df = read_apt_dataframe()
            existing_keys = set()
            for _, row in df.iterrows():
                u = str(row.get("Download Url", "") or "")
                d = str(row.get("Date", "") or "")[:7]
                s = str(row.get("Source", "") or "").lower()
                a = str(row.get("Threat Actor", "") or "").lower()
                existing_keys.add((_normalize_url(u), d, s, a))

            report_key = (
                _normalize_url(entry.get("Download Url", "")),
                str(entry.get("Date", ""))[:7],
                str(entry.get("Source", "")).lower(),
                str(entry.get("Threat Actor", "")).lower(),
            )
            if report_key in existing_keys:
                return jsonify({"error": "A matching entry already exists in the dataset."}), 409

            try:
                pr_url = _create_entry_pr(entry)
            except RuntimeError as e:
                return jsonify({"error": str(e)}), 500

            return jsonify({"prUrl": pr_url, "message": "Entry submitted for review."}), 202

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

def _clean_value(val, fallback="N/A"):
    s = str(val).strip() if val is not None else ""
    return fallback if s.lower() in ("", "none", "null") else s


def run_claude_job(job_id):
    try:
        with excel_lock:
            df = read_apt_dataframe()

        existing_urls = set(df["Download Url"].dropna().astype(str))

        latest_date = "2025-01-01"
        existing_actors_dates = set()
        if not df.empty:
            dates = pd.to_datetime(df["Date"], errors="coerce").dropna()
            if not dates.empty:
                latest_date = dates.max().strftime("%Y-%m-%d")
            for _, row in df.iterrows():
                actor = str(row.get("Threat Actor", "") or "").strip().lower()
                date = str(row.get("Date", "") or "").strip()
                if actor and actor not in ("n/a", "not mentioned") and date:
                    existing_actors_dates.add((actor, date[:7]))  # match on actor + YYYY-MM

        existing_urls_list = "\n".join(f"- {u}" for u in sorted(existing_urls)) if existing_urls else "  (none yet)"

        search_prompt = f"""
        You are a cybersecurity analyst specializing in APT (Advanced Persistent Threat) intelligence.

        Search the web for APT attack technical reports published AFTER {latest_date}. 
        Look for detailed threat intelligence reports from reliables sources like Mandiant, CrowdStrike, Securelist (Kaspersky), ESET, Microsoft Security Blog, Palo Alto, and other reputable cybersecurity vendors.

        IMPORTANT — the following report URLs are already in the database. Do NOT include any of these in your results:
        {existing_urls_list}

        For each relevant APT technical report you find (aim for 2 reports only), extract the following structured information.

        After completing all your searches, output your findings as a JSON array wrapped in <json> tags at the very end of your response. For each technical report you should identify the following properties:

        {{
        "date": "publication date in YYYY-MM-DD format",
        "download_url": "full URL of the report",
        "source": "the technical report publisher (e.g., CheckPoint, Palo Alto Networks)",
        "cve": "comma-separated CVE IDs mentioned in the report, or N/A",
        "zero_day": "TRUE if a zero-day was exploited, FALSE if not, N/A if not mentioned",
        "threat_actor": "name of the APT group or threat actor, or N/A",
        "threat_country": "country the threat actor is attributed to, or N/A. The country name should be in 2-letter format (e.g., US, RU, CN)",
        "victims": "countries being targeted, or N/A. Country names should strictly follow the 2-letter format (e.g., US, RU, CN)",
        "attack_vector": "initial attack vectors and techniques used, or N/A. Group them into one of followings: Spear Phishing, Phishing, Watering Hole, Credential Reuse, Social Engineering, Exploit Vulnerability, Malicious Documents, Covert Channels, Drive-by Download, Removable Media, Website Equipping, Meta Data Monitoring.",
        "malware": "specific malware, tool names, or software frameworks used in the attack from this report, or N/A",
        "start_date": "start date of the attack campaign in YYYY-MM-DD format, or empty string if unknown. If the information is known till the month, approximate the date to be the 15th day of the month.",
        "end_date": "end date of the attack campaign in YYYY-MM-DD format, or empty string if unknown. If the information is known till the month, approximate the date to be the 15th day of the month.",
        "duration": "total duration of the campaign in days as a number, or N/A if unknown",
        "target_sectors": "targeted sectors, or N/A. Group them into one of followings: Government and defense agencies, Corporations and Businesses, Financial institutions, Healthcare, Energy and utilities, Cloud/IoT services, Manufacturing, Education and research institutions, Media and entertainment companies, Critical infrastructure, Non-Governmental Organizations (NGOs) and Nonprofits, Individuals."
        }}

        Rules:
        - Only include detailed technical APT incident reports (not news summaries or opinion pieces)
        - Only include reports published strictly after {latest_date}
        - Do NOT include any URL from the already-in-database list above
        - Use N/A for any field where information is not available
        - Output the complete JSON array inside <json> ... </json> tags at the end
        """

        if not CLAUDE_CLI:
            _write_job(job_id, {
                "status": "error",
                "error": "Claude Code CLI not found. Make sure `claude` is installed and on PATH.",
            })
            return

        result = subprocess.run(
            [CLAUDE_CLI, "-p", search_prompt, "--allowedTools", "WebSearch,WebFetch"],
            capture_output=True,
            text=True,
            timeout=300,
        )

        if result.returncode != 0:
            _write_job(job_id, {
                "status": "error",
                "error": result.stderr.strip() or "Claude Code returned a non-zero exit code.",
            })
            return

        response_text = result.stdout

        json_match = re.search(r"<json>(.*?)</json>", response_text, re.DOTALL)
        if json_match:
            json_str = json_match.group(1).strip()
        else:
            json_match = re.search(r"\[.*\]", response_text, re.DOTALL)
            if not json_match:
                _write_job(job_id, {
                    "status": "error",
                    "error": "Claude did not return structured results. Please try again.",
                })
                return
            json_str = json_match.group()

        json_str = re.sub(r"^```(?:json)?\n?", "", json_str.strip())
        json_str = re.sub(r"\n?```$", "", json_str.strip()).strip()

        try:
            extracted_entries = json.loads(json_str)
            if not isinstance(extracted_entries, list):
                extracted_entries = [extracted_entries]
        except json.JSONDecodeError:
            _write_job(job_id, {
                "status": "error",
                "error": "Failed to parse Claude's response. Please try again.",
            })
            return

        # Resolve threat actor names and countries against the reference lookup
        for item in extracted_entries:
            if not isinstance(item, dict):
                continue
            actor_raw = _clean_value(item.get("threat_actor", ""), "").strip()
            if actor_raw and actor_raw.lower() not in ("n/a", "not mentioned", ""):
                match = threat_actor_lookup.get(actor_raw.lower())
                if match:
                    primary_name, country = match
                    item["threat_actor"] = primary_name
                    if country and country != "N/A":
                        item["threat_country"] = country

        added_entries = []
        skipped = 0

        with excel_lock:
            df = read_apt_dataframe()
            existing_urls = set(df["Download Url"].dropna().astype(str))
            # Secondary dedup: same threat actor reported in the same month from a different URL
            existing_actor_months = set()
            for _, row in df.iterrows():
                actor = str(row.get("Threat Actor", "") or "").strip().lower()
                date = str(row.get("Date", "") or "").strip()
                if actor and actor not in ("n/a", "not mentioned") and len(date) >= 7:
                    existing_actor_months.add((actor, date[:7]))

            for item in extracted_entries:
                if not isinstance(item, dict):
                    continue

                url = _clean_value(item.get("download_url", ""), "")
                if not url or url in existing_urls:
                    skipped += 1
                    continue

                actor_key = _clean_value(item.get("threat_actor", ""), "").lower()
                date_key = _clean_value(item.get("date", ""), "")[:7]
                if (actor_key and actor_key not in ("n/a", "not mentioned")
                        and date_key
                        and (actor_key, date_key) in existing_actor_months):
                    skipped += 1
                    continue

                entry = {
                    "Date": _clean_value(item.get("date"), ""),
                    "Download Url": url,
                    "Source": _clean_value(item.get("source")),
                    "CVE": _clean_value(item.get("cve")),
                    "Zero-Day": _clean_value(item.get("zero_day")),
                    "Threat Actor": _clean_value(item.get("threat_actor")),
                    "Threat Country": _clean_value(item.get("threat_country")),
                    "Victims": _clean_value(item.get("victims")),
                    "New Start Date": _clean_value(item.get("start_date"), ""),
                    "New End Date": _clean_value(item.get("end_date"), ""),
                    "Duration": _clean_value(item.get("duration")),
                    "AttackVector": _clean_value(item.get("attack_vector")),
                    "Malware": _clean_value(item.get("malware")),
                    "Target Sectors": _clean_value(item.get("target_sectors")),
                }

                if entry["Date"]:
                    parsed = pd.to_datetime(entry["Date"], errors="coerce")
                    entry["Date"] = "" if pd.isna(parsed) else parsed.strftime("%Y-%m-%d")

                df = pd.concat(
                    [df, pd.DataFrame([entry], columns=ENTRY_COLUMNS)],
                    ignore_index=True,
                )
                existing_urls.add(url)
                if actor_key and date_key:
                    existing_actor_months.add((actor_key, date_key))
                added_entries.append({
                    "threatActor": entry["Threat Actor"],
                    "url": url,
                    "date": entry["Date"],
                })

            if added_entries:
                write_apt_dataframe(df)

        _write_job(job_id, {
            "status": "done",
            "added": len(added_entries),
            "skipped": skipped,
            "entries": added_entries,
        })

    except subprocess.TimeoutExpired:
        _write_job(job_id, {
            "status": "error",
            "error": "Claude Code timed out after 5 minutes. Try again.",
        })
    except Exception as e:
        _write_job(job_id, {"status": "error", "error": str(e)})


@app.route('/run-claude', methods=['POST'])
def run_claude_start():
    job_id = str(uuid.uuid4())
    _write_job(job_id, {"status": "running"})

    thread = threading.Thread(target=run_claude_job, args=(job_id,))
    thread.daemon = True
    thread.start()

    return jsonify({"jobId": job_id}), 202


@app.route('/run-claude/<job_id>', methods=['GET'])
def run_claude_status(job_id):
    job = _read_job(job_id)
    if job is None:
        return jsonify({"error": "Job not found."}), 404
    return jsonify(job), 200


# ---------------------------------------------------------------------------
# Shared validation helpers
# ---------------------------------------------------------------------------

def _normalize_zero_day_value(value):
    s = str(value).strip().upper() if value is not None else ""
    if s in ("1", "TRUE"):
        return "TRUE"
    if s in ("0", "FALSE"):
        return "FALSE"
    return "N/A"


def _normalize_url(url):
    url = str(url).strip().lower()
    for prefix in ("https://", "http://"):
        if url.startswith(prefix):
            url = url[len(prefix):]
            break
    if url.startswith("www."):
        url = url[4:]
    return url.rstrip("/")


def _url_exists(url, timeout=10):
    try:
        headers = {"User-Agent": "Mozilla/5.0 (compatible; APTMap-Verifier/1.0)"}
        resp = requests.head(url, headers=headers, timeout=timeout, allow_redirects=True)
        if resp.status_code < 400:
            return True
        if resp.status_code in (405, 403, 406):
            resp = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True, stream=True)
            resp.close()
            return resp.status_code < 400
        return False
    except Exception:
        return False


def _normalize_import_entry(entry, partial=False):
    """Validate and normalise an entry dict. Returns (cleaned_dict, error_str_or_None)."""
    if not isinstance(entry, dict):
        return None, "Entry must be a JSON object."

    cleaned = {}

    # Date
    date_val = str(entry.get("Date", "") or "").strip()
    if date_val:
        parsed = pd.to_datetime(date_val, errors="coerce")
        if pd.isna(parsed):
            return None, f"Date '{date_val}' is not a valid date."
        cleaned["Date"] = parsed.strftime("%Y-%m-%d")
    elif not partial:
        return None, "Date is required."
    else:
        cleaned["Date"] = ""

    # Download Url
    url_val = str(entry.get("Download Url", "") or "").strip()
    if url_val:
        if not re.match(r"^https?://", url_val, re.IGNORECASE):
            return None, f"Download Url must start with http:// or https://."
        cleaned["Download Url"] = url_val
    elif not partial:
        return None, "Download Url is required."
    else:
        cleaned["Download Url"] = ""

    # Source
    source_val = str(entry.get("Source", "") or "").strip()
    if not source_val and not partial:
        return None, "Source is required."
    cleaned["Source"] = source_val or ""

    # Simple string fields
    for col in ("CVE", "Threat Actor", "Threat Country", "Victims", "Malware"):
        v = str(entry.get(col, "") or "").strip()
        cleaned[col] = v if v else "N/A"

    # Zero-Day
    cleaned["Zero-Day"] = _normalize_zero_day_value(entry.get("Zero-Day", "N/A"))

    # Date range fields
    for col in ("New Start Date", "New End Date"):
        v = str(entry.get(col, "") or "").strip()
        if v:
            parsed = pd.to_datetime(v, errors="coerce")
            cleaned[col] = "" if pd.isna(parsed) else parsed.strftime("%Y-%m-%d")
        else:
            cleaned[col] = ""

    # Duration
    dur = str(entry.get("Duration", "") or "").strip()
    cleaned["Duration"] = dur if dur else "N/A"

    # AttackVector — canonicalise against allowed list
    av_raw = str(entry.get("AttackVector", "") or "").strip()
    if av_raw and av_raw.upper() != "N/A":
        parts = [p.strip() for p in re.split(r"[,;]+", av_raw) if p.strip()]
        canonicalised = [ALLOWED_ATTACK_VECTORS.get(p.lower(), p) for p in parts]
        cleaned["AttackVector"] = ", ".join(canonicalised)
    else:
        cleaned["AttackVector"] = "N/A"

    # Target Sectors — canonicalise against allowed list
    ts_raw = str(entry.get("Target Sectors", "") or "").strip()
    if ts_raw and ts_raw.upper() != "N/A":
        parts = [p.strip() for p in re.split(r"[,;]+", ts_raw) if p.strip()]
        canonicalised = [ALLOWED_TARGET_SECTORS.get(p.lower(), p) for p in parts]
        cleaned["Target Sectors"] = ", ".join(canonicalised)
    else:
        cleaned["Target Sectors"] = "N/A"

    return cleaned, None


# ---------------------------------------------------------------------------
# LLM extraction helpers (for /extract-report)
# ---------------------------------------------------------------------------

_ENTRY_SCHEMA = """{
  "date": "publication date in YYYY-MM-DD format",
  "download_url": "full URL of the report",
  "source": "the technical report publisher (e.g., CheckPoint, Palo Alto Networks)",
  "cve": "comma-separated CVE IDs mentioned in the report, or N/A",
  "zero_day": "TRUE if a zero-day was exploited, FALSE if not, N/A if not mentioned",
  "threat_actor": "name of the APT group or threat actor, or N/A",
  "threat_country": "country attributed to the threat actor in ISO 3166-1 alpha-2 format, e.g., US, RU, CN, or N/A",
  "victims": "comma-separated victim countries in ISO 3166-1 alpha-2 format, e.g., US, RU, CN, or N/A",
  "start_date": "earliest known discovery date of related activity in YYYY-MM-DD format, or empty string if unknown",
  "end_date": "latest known discovery date of related activity in YYYY-MM-DD format, or empty string if unknown",
  "duration": "total duration of the campaign in days as a number, or N/A if unknown",
  "attack_vector": "initial attack vectors, or N/A. Use: Spear Phishing, Phishing, Watering Hole, Credential Reuse, Social Engineering, Exploit Vulnerability, Malicious Documents, Covert Channels, Drive-by Download, Removable Media, Website Equipping, Meta Data Monitoring.",
  "malware": "specific malware or tool names used in the attack, or N/A",
  "target_sectors": "targeted sectors, or N/A. Use: Government and Defense Agencies, Corporations and Businesses, Financial Institutions, Healthcare, Energy and Utilities, Cloud/IoT Services, Manufacturing, Education and Research Institutions, Media and Entertainment Companies, Critical Infrastructure, Non-Governmental Organizations (NGOs) and Nonprofits, Individuals."
}"""


def _parse_llm_json(text):
    m = re.search(r"<json>(.*?)</json>", text, re.DOTALL)
    if m:
        raw = m.group(1).strip()
    else:
        m = re.search(r"```json\s*(.*?)```", text, re.DOTALL)
        if m:
            raw = m.group(1).strip()
        else:
            m = re.search(r"(\[.*\]|\{.*\})", text, re.DOTALL)
            if not m:
                return None
            raw = m.group(1).strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _map_llm_item_to_entry(item):
    actor_raw = str(item.get("threat_actor", "") or "").strip()
    country_raw = str(item.get("threat_country", "") or "").strip()
    if actor_raw and actor_raw.lower() not in ("n/a", "not mentioned", ""):
        match = threat_actor_lookup.get(actor_raw.lower())
        if match:
            actor_raw, country_raw = match[0], match[1]
    return {
        "Date": str(item.get("date", "") or "").strip(),
        "Download Url": str(item.get("download_url", "") or "").strip(),
        "Source": str(item.get("source", "") or "").strip(),
        "CVE": str(item.get("cve", "") or "N/A").strip(),
        "Zero-Day": str(item.get("zero_day", "") or "N/A").strip(),
        "Threat Actor": actor_raw or "N/A",
        "Threat Country": country_raw or "N/A",
        "Victims": str(item.get("victims", "") or "N/A").strip(),
        "New Start Date": str(item.get("start_date", "") or "").strip(),
        "New End Date": str(item.get("end_date", "") or "").strip(),
        "Duration": str(item.get("duration", "") or "N/A").strip(),
        "AttackVector": str(item.get("attack_vector", "") or "N/A").strip(),
        "Malware": str(item.get("malware", "") or "N/A").strip(),
        "Target Sectors": str(item.get("target_sectors", "") or "N/A").strip(),
    }


def _extract_pdf_text(pdf_bytes):
    try:
        import pypdf
        reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    except Exception as e:
        raise RuntimeError(f"Could not extract PDF text: {e}")


def _fetch_report_text(report_url):
    try:
        from bs4 import BeautifulSoup
        headers = {"User-Agent": "Mozilla/5.0 (compatible; APTMap/1.0)"}
        resp = requests.get(report_url, headers=headers, timeout=30)
        resp.raise_for_status()
        ct = resp.headers.get("Content-Type", "")
        if "pdf" in ct or report_url.lower().endswith(".pdf"):
            return _extract_pdf_text(resp.content)
        soup = BeautifulSoup(resp.content, "html.parser")
        text = soup.get_text(" ", strip=True)
        return text[:60000]
    except Exception as e:
        raise RuntimeError(f"Could not fetch report: {e}")


def _build_extraction_prompt(report_text):
    return (
        "You are a cybersecurity analyst specializing in APT intelligence.\n"
        "The following is the full text of ONE APT technical report. "
        "Extract exactly one entry using the JSON schema below. "
        "Return a single JSON object inside <json>...</json> tags. "
        "Use N/A for unknown fields, empty string for unknown dates.\n\n"
        f"Schema:\n{_ENTRY_SCHEMA}\n\n"
        f"Report:\n{report_text}"
    )


def _complete_llm(llm, api_key, prompt):
    if llm == "claude":
        client = anthropic.Anthropic(api_key=api_key)
        msg = client.messages.create(
            model="claude-opus-4-8",
            max_tokens=8000,
            messages=[{"role": "user", "content": prompt}],
        )
        return msg.content[0].text
    elif llm == "gemini":
        import google.generativeai as genai
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel("gemini-3.5-flash")
        resp = model.generate_content(prompt)
        return resp.text
    elif llm == "chatgpt":
        client = openai.OpenAI(api_key=api_key)
        resp = client.chat.completions.create(
            model="gpt-5.5",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=8000,
        )
        return resp.choices[0].message.content
    else:
        raise ValueError(f"Unknown LLM: {llm}")


def extract_report_job(job_id, llm, api_key, source_type, url, pdf_bytes):
    try:
        if source_type == "pdf":
            report_text = _extract_pdf_text(pdf_bytes)
        else:
            report_text = _fetch_report_text(url)

        if not report_text.strip():
            _write_job(job_id, {"status": "error", "error": "Could not extract any text from the report."})
            return

        response_text = _complete_llm(llm, api_key, _build_extraction_prompt(report_text))

        obj = _parse_llm_json(response_text)
        if obj is None:
            preview = response_text[:200].replace("\n", " ")
            _write_job(job_id, {"status": "error", "error": f"Model did not return valid JSON. Response preview: {preview}"})
            return

        item = obj[0] if isinstance(obj, list) else obj
        entry = _map_llm_item_to_entry(item)

        if source_type == "url" and not entry.get("Download Url"):
            entry["Download Url"] = url

        normalized, err = _normalize_import_entry(entry, partial=True)
        final_entry = normalized if normalized else entry

        _write_job(job_id, {"status": "done", "entry": final_entry})
    except Exception as e:
        _write_job(job_id, {"status": "error", "error": str(e)})


@app.route("/extract-report", methods=["POST"])
def extract_report_start():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    llm = payload.get("llm", "")
    api_key = payload.get("apiKey", "").strip()
    source_type = payload.get("sourceType", "")

    if llm not in ("claude", "gemini", "chatgpt"):
        return jsonify({"error": "llm must be one of: claude, gemini, chatgpt"}), 400
    if not api_key:
        return jsonify({"error": "apiKey is required."}), 400
    if source_type not in ("url", "pdf"):
        return jsonify({"error": "sourceType must be url or pdf"}), 400

    url = None
    pdf_bytes = None

    if source_type == "url":
        url = payload.get("url", "").strip()
        if not re.match(r"^https?://", url, re.IGNORECASE):
            return jsonify({"error": "url must start with http:// or https://"}), 400
    else:
        pdf_b64 = payload.get("pdfBase64", "")
        if not pdf_b64:
            return jsonify({"error": "pdfBase64 is required for PDF source."}), 400
        try:
            pdf_bytes = base64.b64decode(pdf_b64)
        except Exception:
            return jsonify({"error": "pdfBase64 is not valid base64."}), 400
        if len(pdf_bytes) > 15 * 1024 * 1024:
            return jsonify({"error": "PDF exceeds 15 MB limit."}), 400

    job_id = str(uuid.uuid4())
    _write_job(job_id, {"status": "running"})
    t = threading.Thread(target=extract_report_job, args=(job_id, llm, api_key, source_type, url, pdf_bytes))
    t.daemon = True
    t.start()

    return jsonify({"jobId": job_id}), 202


@app.route("/extract-report/<job_id>", methods=["GET"])
def extract_report_status(job_id):
    job = _read_job(job_id)
    if job is None:
        return jsonify({"error": "Job not found."}), 404
    return jsonify(job), 200


# ---------------------------------------------------------------------------
# Import JSON endpoint
# ---------------------------------------------------------------------------

@app.route("/import-apt-data", methods=["POST"])
def import_apt_data():
    try:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Request body must be a JSON object."}), 400

        raw_entries = payload.get("entries")
        if not isinstance(raw_entries, list) or not raw_entries:
            return jsonify({"error": "entries must be a non-empty array."}), 400

        summary = {"added": 0, "skipped_duplicate": 0, "skipped_invalid": 0,
                   "skipped_unreachable": 0, "errors": []}

        with excel_lock:
            df = read_apt_dataframe()

        existing_keys = set()
        for _, row in df.iterrows():
            u = str(row.get("Download Url", "") or "")
            d = str(row.get("Date", "") or "")[:7]
            s = str(row.get("Source", "") or "").lower()
            a = str(row.get("Threat Actor", "") or "").lower()
            existing_keys.add((_normalize_url(u), d, s, a))

        rows_to_add = []
        for idx, raw in enumerate(raw_entries):
            entry, error = _normalize_import_entry(raw)
            if error:
                summary["skipped_invalid"] += 1
                summary["errors"].append({"index": idx, "error": error})
                continue

            report_key = (
                _normalize_url(entry.get("Download Url", "")),
                str(entry.get("Date", ""))[:7],
                str(entry.get("Source", "")).lower(),
                str(entry.get("Threat Actor", "")).lower(),
            )
            if report_key in existing_keys:
                summary["skipped_duplicate"] += 1
                continue

            if not _url_exists(entry["Download Url"]):
                summary["skipped_unreachable"] += 1
                summary["errors"].append({"index": idx, "error": "URL is not reachable."})
                continue

            rows_to_add.append(entry)
            existing_keys.add(report_key)

        if rows_to_add:
            with excel_lock:
                df = read_apt_dataframe()
                new_rows = pd.DataFrame(rows_to_add, columns=ENTRY_COLUMNS)
                df = pd.concat([df, new_rows], ignore_index=True)
                write_apt_dataframe(df)
            summary["added"] = len(rows_to_add)

        return jsonify(summary), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# GitHub PR helpers
# ---------------------------------------------------------------------------

def _sanitize_branch_slug(text, max_len=40):
    slug = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    return slug[:max_len] or "entry"


def _build_pr_body(entry):
    rows = "\n".join(
        f"| **{col}** | {str(entry.get(col, '')).replace('|', '&#124;')} |"
        for col in ENTRY_COLUMNS
    )
    return f"""## New APT Entry Submission

| Field | Value |
|-------|-------|
{rows}

---
*Submitted via APT Map*"""


def _create_entry_pr(entry):
    """
    Using the server-side GITHUB_TOKEN, create a branch on the repo and open a PR
    with the new entry for review. Token is stored in the server environment only;
    the open-source code lets users verify it is only used to create PRs.
    Returns the PR HTML URL.
    """
    if not GITHUB_TOKEN:
        raise RuntimeError("GITHUB_TOKEN is not configured on the server.")

    try:
        g = Github(GITHUB_TOKEN)
        repo = g.get_repo(GITHUB_REPO)
    except GithubException as e:
        raise RuntimeError(f"GitHub authentication failed: {e.data.get('message', str(e))}")

    try:
        gh_file = repo.get_contents(GITHUB_EXCEL_PATH, ref="main")
        file_sha = gh_file.sha
        excel_bytes = base64.b64decode(gh_file.content)
    except GithubException as e:
        raise RuntimeError(f"Could not read {GITHUB_EXCEL_PATH}: {e.data.get('message', str(e))}")

    df = pd.read_excel(io.BytesIO(excel_bytes))
    df = pd.concat([df, pd.DataFrame([entry], columns=ENTRY_COLUMNS)], ignore_index=True)
    buf = io.BytesIO()
    df.to_excel(buf, index=False)
    new_excel_bytes = buf.getvalue()

    date_slug = str(entry.get("Date", datetime.utcnow().strftime("%Y-%m-%d")))[:10]
    actor_slug = _sanitize_branch_slug(entry.get("Threat Actor", "unknown"), 30)
    branch_name = f"submission/{date_slug}-{actor_slug}-{uuid.uuid4().hex[:6]}"

    try:
        main_sha = repo.get_branch("main").commit.sha
        repo.create_git_ref(f"refs/heads/{branch_name}", main_sha)
    except GithubException as e:
        raise RuntimeError(f"Could not create branch: {e.data.get('message', str(e))}")

    try:
        repo.update_file(
            GITHUB_EXCEL_PATH,
            f"Add entry: {entry.get('Threat Actor', 'unknown')} - {entry.get('Source', '')} ({date_slug})",
            new_excel_bytes,
            file_sha,
            branch=branch_name,
        )
    except GithubException as e:
        raise RuntimeError(f"Could not commit file: {e.data.get('message', str(e))}")

    try:
        pr = repo.create_pull(
            title=f"New entry: {entry.get('Threat Actor', 'N/A')} - {entry.get('Source', 'N/A')} ({date_slug})",
            body=_build_pr_body(entry),
            head=branch_name,
            base="main",
        )
    except GithubException as e:
        raise RuntimeError(f"Could not create pull request: {e.data.get('message', str(e))}")

    return pr.html_url


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)), debug=True, use_reloader=True)

