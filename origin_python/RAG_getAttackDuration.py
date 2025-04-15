#import Essential dependencies
import os
from langchain.prompts import ChatPromptTemplate
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_google_genai import (HarmBlockThreshold, HarmCategory)
import pandas as pd
from tqdm import tqdm
from datetime import datetime
import re

LLM_MODEL = "gemini-1.5-flash-latest"  #"models/text-bison-001"
CSV_FILE = "ArticlesDataset/LLM_Answered_MergedArticles_IOCParsed_MAIN_Preprocessed.csv"
OUTPUT_FILE = "ArticlesDataset/LLM_Answered_MergedArticles_IOCParsed_MAIN_Preprocessed_TIMESTAMPS.csv"
gemini_api_key = os.environ["GOOGLE_API_KEY"]


def get_attack_duration(timestamps_str):
    # Convert the input string into datetime objects
    timestamps = [datetime.strptime(date.strip(), "%d %B %Y") for date in timestamps_str.split(",")]
    start_date = min(timestamps)
    end_date = max(timestamps)
    duration = end_date - start_date
    return start_date, end_date, duration.days

#function to load the OPENAI LLM
def load_llm(apiKey):

    llm = ChatGoogleGenerativeAI(
        model=LLM_MODEL, 
        safety_settings={HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT: HarmBlockThreshold.BLOCK_NONE,
                         HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT: HarmBlockThreshold.BLOCK_NONE,
                         HarmCategory.HARM_CATEGORY_HATE_SPEECH: HarmBlockThreshold.BLOCK_NONE,
                         HarmCategory.HARM_CATEGORY_HARASSMENT: HarmBlockThreshold.BLOCK_NONE},
        api_key=apiKey
    )
    return llm

def initialize_all_answers():
    return {
        "Date": [],
        "Filename": [],
        "Title": [],
        "Download Url": [],
        "Source": [],
        "CVE": [],
        "MITRE_ID": [],
        "YARA": [],
        "Zero-Day": [],
        "Threat Actor": [],
        "Threat Country": [],
        "Motivation": [],
        "First seen": [],
        "Victims": [],
        "InitialVector": [],
        "Malware": [],
        "Timeline": [],
        "Duration": [],
        "Start Date":[],
        "End Date":[],
        "Target Sectors": [],
    }
    
def parse_response(response_text):
    start_date = re.search(r"Start Date:\s*(.+)", response_text)
    end_date = re.search(r"End Date:\s*(.+)", response_text)
    duration = re.search(r"Total Duration:\s*(.+)", response_text)

    return {
        "start_date": start_date.group(1).strip() if start_date else "Not specified",
        "end_date": end_date.group(1).strip() if end_date else "Not specified",
        "duration": duration.group(1).strip() if duration else "Not specified"
    }

def load_prompt():
    prompt_template = """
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
    prompt = ChatPromptTemplate.from_template(prompt_template)
    return prompt


if __name__ == '__main__':
    contents = pd.read_csv(CSV_FILE)
    
    if os.path.exists(OUTPUT_FILE) and os.path.getsize(OUTPUT_FILE) > 0:
        output_df = pd.read_csv(OUTPUT_FILE)
        start_index = output_df.shape[0]
        print(f"Resuming from index {start_index}")
    else:
        output_df = pd.DataFrame()
        start_index = 0
        print("Starting processing from the beginning")
    
    batch_answers = initialize_all_answers()
    batch_size = 5
    
    cnt = 0
    total_articles = len(contents)
    for i in (progress_bar := tqdm(range(start_index, total_articles))):
        timestamps_input = contents['Timeline'][i]
        releaseDate = contents['Date'][i]
        
        # Get the Gemini API key from environment variable or specify here
        llm = load_llm(gemini_api_key)
        prompt = load_prompt()

        # Format the input for the prompt and invoke the LLM
        query = prompt.format_prompt(timestamps=timestamps_input, releaseDate = releaseDate)
        response = llm.invoke(query)
        
        parsed_response = parse_response(response.content)
        
        batch_answers["Date"].append(contents["Date"][i])
        batch_answers["Filename"].append(contents["Filename"][i])
        batch_answers["Title"].append(contents["Title"][i])
        batch_answers["Download Url"].append(contents["Download Url"][i])
        batch_answers["Source"].append(contents["Source"][i])
        batch_answers["CVE"].append(contents["CVE"][i])
        batch_answers["MITRE_ID"].append(contents["MITRE_ID"][i])
        batch_answers["YARA"].append(contents["YARA"][i])
        batch_answers["Zero-Day"].append(contents["Zero-Day"][i])
        batch_answers["Threat Actor"].append(contents["Threat Actor"][i])
        batch_answers["Threat Country"].append(contents["Threat Country"][i])
        batch_answers["Motivation"].append(contents["Motivation"][i])
        batch_answers["First seen"].append(contents["First seen"][i])
        batch_answers["Victims"].append(contents["Victims"][i])
        batch_answers["InitialVector"].append(contents["InitialVector"][i])
        batch_answers["Malware"].append(contents["Malware"][i])
        batch_answers["Timeline"].append(contents["Timeline"][i])
        batch_answers["Target Sectors"].append(contents["Target Sectors"][i])
        batch_answers["Start Date"].append(parsed_response["start_date"])
        batch_answers["End Date"].append(parsed_response["end_date"])
        batch_answers["Duration"].append(parsed_response["duration"])
        
        # print("Responce is", response.content)
        # print("Parsed responce is", parsed_response)
        # print(batch_answers["Start Date"], batch_answers["End Date"], batch_answers["Duration"])
        
        cnt+=1
        if cnt == batch_size:
            cnt = 0  # Reset counter
            new_answers_df = pd.DataFrame(batch_answers)
            
            # Optional: Ensure that the columns align
            if not output_df.empty:
                missing_cols = set(output_df.columns) - set(new_answers_df.columns)
                for col in missing_cols:
                    new_answers_df[col] = "Not specified"
                    
            # Append only the current batch answers to output_df
            output_df = pd.concat([output_df, new_answers_df], ignore_index=True)

            # Save to CSV
            output_df.to_csv(OUTPUT_FILE, index=False)
            batch_answers = initialize_all_answers()

    if cnt > 0:
        new_answers_df = pd.DataFrame(batch_answers)
        output_df = pd.concat([output_df, new_answers_df], ignore_index=True)
        output_df.to_csv(OUTPUT_FILE, index=False)