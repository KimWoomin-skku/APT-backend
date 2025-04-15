# Importing the libraries I will need
import pandas as pd
import numpy as np
import requests
import os 
import re
from tqdm import tqdm
import fitz

# Global variables
start_year = 2014
end_year = 2023
input_file = 'ArticlesDataset/MergedArticles_IOCParsed_New.csv'
file_folder = ['APT_CyberCriminal_Campagin_Collections Reports', 'APTnotes Reports', 'Malpedia Reports']
output_file = f'ArticlesDataset/MergedArticles_IOCParsed_New.csv'

def main():
    contents = pd.read_csv(input_file)
    
    # some data cleaning
    #contents.drop([0, 1], inplace=True)
    contents['Date'] = pd.to_datetime(contents['Date'])
    mask = (contents['Date'].dt.year >= start_year) & (contents['Date'].dt.year <= end_year)
    contents = contents.loc[mask]
    contents.reset_index(drop=True, inplace=True)
    
    get_pdfs(start_year, end_year, contents)
    
    with open('sources.txt', 'r') as f:
        initial_sources = f.read().split('\n')
    cve, mitre, yara = get_data(start_year, end_year, contents, initial_sources)
    
    # saving the data from articles
    contents["CVE"] = cve
    contents["MITRE"] = mitre
    contents["YARA"] = yara

    contents.to_csv(output_file, index=False)
    

def get_data(start_year, end_year, contents, initial_sources):
    cve_list = []
    mitre_list = []
    yara_list = []
    
    for i in (progress_bar := tqdm(range(0, len(contents)))):
        progress_bar.set_description("Extracting data from PDF")
        year = contents['Date'][i].year
        
        for folder in file_folder:
            try:
                # Construct the file path for the current folder
                document = f'./Reports/{folder}/{year}/{contents["Filename"][i]}.pdf'
                
                # Check if the file exists in the current folder
                if os.path.exists(document):
                    text = extract_text_from_pdf(document)
                    break  # File found, exit the loop
            except Exception as e:
                print(f"Error extracting text from {document}: {e}")
                continue  # Continue searching in the next folder if an error occurs
        
        cve, mitre, yara = extract_data_from_text(text, year)
        cve_list.append(cve)
        mitre_list.append(mitre)
        yara_list.append(yara)
        
    return cve_list, mitre_list, yara_list

def clean_output(list_str):
    # Check if the entry is NaN or empty
    if pd.isna(list_str) or list_str.strip() == "":
        return ""  # Return empty string if no information
    
    # Remove unwanted characters and split by commas or newline
    list_orig = list_str.replace('\n', '').replace("'", "").replace("[", "").replace("]", "").split(", ")
    # Rejoin as a comma-separated string
    cleaned_list = ", ".join(list_orig).strip()
    return cleaned_list

'''
def extract_dates_from_text(text, publish_date):
    date_patterns = [
        r'\b\d{4}\b',  # Matches years (e.g., 2013, 2014)
        r'\b(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{4}\b',  # "Month YYYY"
        r'\b(?:Spring|Summer|Autumn|Fall|Winter)\s+\d{4}\b',  # "Season YYYY"
        r'\b\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b',  # "DD/MM/YYYY" or "MM-DD-YYYY"
        r'\b(?:Late|Early|Middle)\s+\w+\s+\d{4}\b'  # "Late October 2014"
    ]
    combined_pattern = "|".join(date_patterns)
    extracted_dates = re.findall(combined_pattern, text)

    # Extract years from the matched dates
    years = []
    for date in extracted_dates:
        # Check for YYYY format in extracted data
        year_match = re.search(r'\b\d{4}\b', date)
        if year_match:
            year = int(year_match.group())
            if 2000 <= year <= publish_date:  # Filter years between 2010 and publish_date
                years.append(year)
    
    return sorted(set(years))
'''

def extract_data_from_text(text):
    payload = text
    url = "https://api.iocparser.com/raw"
    headers = {
    'Content-Type': 'text/plain'
    }

    response = requests.request("POST", url, headers=headers, json=payload)
    print(response.json()['data'])
    cve = response.json()['data']['CVE']
    mitre = response.json()['data']['MITRE_ATT&CK']
    yara = response.json()['data']['YARA_RULE']
    
    return cve, mitre, yara

# This code is used to download the pdf files from the file, in order to analyze them further
def get_pdfs(start_year, end_year, contents):       
    for i in (progress_bar := tqdm(range(len(contents)))):
        year = contents['Date'][i].year
        if start_year <= year <= end_year:
            filename = contents['Filename'][i]
            file_found = False
            
            for folder in file_folder:
                directory = f'./Reports/{folder}/{year}'
                file_path = f'{directory}/{filename}.pdf'
                
                if os.path.exists(file_path):
                    file_found = True
                    break
            
            if not file_found:
                # Create directory if it doesn't exist
                if not os.path.exists(directory):
                    os.makedirs(directory)

                # Download and save the file
                response = requests.get(contents['Download Url'][i])
                with open(file_path, 'wb') as f:
                    f.write(response.content)
                
        progress_bar.set_description('Downloading PDF articles')

def extract_text_from_pdf(filename):
    text = ""
    try:
        doc = fitz.open(filename)
        for page in doc:
            text += page.get_text()
        return text
    except:
        return text

if __name__ == "__main__":
    main()