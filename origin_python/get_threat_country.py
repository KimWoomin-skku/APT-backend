import pandas as pd
import numpy as np
import requests
import os 
from tqdm import tqdm
import fitz
import re
import ast

def get_threat_country(contents, threat_df):
    country = []
    motivation = []
    first_seen = []
    
    threat_df['First seen'] = threat_df['First seen'].dropna().astype(int).astype(str)
    for i in (progress_bar := tqdm(range(len(contents)))):
        actor = contents['LLM Threat Actor'][i]
        if pd.isna(actor):
            country.append("")  # Handle NaN values explicitly
            motivation.append("")
            first_seen.append("")
    
        else:
            actor_list = actor.split(', ')
            countries = []
            motivations = []
            first_seens = []
    
            
            country = get_threat_info(threat_df, actor_list, 'Country', country, countries)
            motivation = get_threat_info(threat_df, actor_list, 'Motivation', motivation, motivations)
            first_seen = get_threat_info(threat_df, actor_list, 'First seen', first_seen, first_seens)
            
        progress_bar.set_description("Getting threat actor's country information")
    return country, motivation, first_seen
'''
def get_threat_info(threat_df, actor_list, column, main_data, sep_data):
    for act in actor_list:
        # Convert actor name to lowercase for case-insensitive matching
        act_lower = act.strip().lower()

        # First, try to find the actor in the 'Threat Actor' column (case insensitive)
        temp_df = threat_df[threat_df['Threat Actor'].str.strip().str.lower() == act_lower]

        # If no match found in 'Threat Actor', search in 'Other Names' column (case insensitive)
        if temp_df.empty:
            temp_df = threat_df[threat_df['Other Names'].str.lower().str.contains(fr'\b{re.escape(act_lower)}\b', na=False, case=False)]

        # Check if the dataframe slice is empty or no main data available
        if temp_df.empty or temp_df[column].isna().all():
            sep_data.append("NaN")  # Append "NaN" explicitly if no main data
        else:
            # Get unique sep_data for this actor, remove NaN before extracting unique values
            extracted_data = temp_df[column].dropna().unique()
            if extracted_data.size > 0:
                sep_data.extend(extracted_data)
            else:
                sep_data.append("NaN")

    data_string = '; '.join(sep_data)
    main_data.append(data_string)
    return main_data
'''
def get_threat_info(threat_df, actor_list, column, main_data, sep_data):
    for act in actor_list:
        # First, try to find the actor in the 'Threat Actor' column
        temp_df = threat_df[threat_df['Threat Actor'].str.strip() == act.strip()]
        
        # If no match found in 'Threat Actor', search in 'Other Names' column
        if temp_df.empty:
            for i in range(len(threat_df)):
                isFound = False
                if pd.notna(threat_df['Other Names'][i]):
                    other_names = threat_df['Other Names'][i].split(', ')
                    for name in other_names:
                        if (name == act):
                            temp_df = threat_df.iloc[[i]]
                            isFound = True
                            break
                if (isFound):
                    break

        # Check if the dataframe slice is empty or no main data available
        if temp_df.empty or temp_df[column].isna().all():
            sep_data.append("NaN")  # Append "NaN" explicitly if no main data
        else:
            # Get unique sep_data for this actor, remove NaN before extracting unique values
            extracted_data = temp_df[column].dropna().unique()
            if extracted_data.size > 0:
                sep_data.extend(extracted_data)
            #else:
                #sep_data.append("NaN")

    data_string = '; '.join(sep_data)
    main_data.append(data_string)
    return main_data

threat_actor_file = 'ThreatDataset/MergedThreatCleanData.csv'
input_file = 'ArticlesDataset/LLM_AnswersForMerged_Preprocessed.csv'

contents = pd.read_csv(input_file)
threat_df = pd.read_csv(threat_actor_file)

contents['LLM Threat Actor'] = contents['LLM Threat Actor'].str.lower()
threat_df['Threat Actor'] = threat_df['Threat Actor'].str.lower()
threat_df['Other Names'] = threat_df['Other Names'].str.lower()

country, motivation, first_seen = get_threat_country(contents, threat_df)

contents['Country'] = country
contents['Motivation'] = motivation
contents['First seen'] = first_seen

contents.to_csv("LLM_NewAnswers.csv", index = False)