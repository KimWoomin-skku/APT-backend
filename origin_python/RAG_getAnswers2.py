import os
import time
import pandas as pd
from tqdm import tqdm
from langchain_community.vectorstores import FAISS
from langchain_openai import OpenAIEmbeddings
from langchain.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_core.runnables import RunnablePassthrough
from langchain_google_genai import GoogleGenerativeAIEmbeddings

CSV_FILE = "ArticlesDataset/MergedArticles_IOCParsed_MAIN.csv"
#CSV_FILE = "ArticlesDataset/ManualAnswerCheck_IoCparsed_Timeline_MAIN.csv"
LLM_MODEL = ""
EMBEDDING_MODEL = ""
isGPT = False
isOpenEmb = False

google_api = os.environ["GOOGLE_API_KEY"]

def load_knowledgeBase(article):
    DB_FAISS_PATH = ''
    if (isOpenEmb):
        DB_FAISS_PATH = f'vectorstoreFullOpenAI_EMB/db_faiss_{article}'
        embeddings = OpenAIEmbeddings(model=EMBEDDING_MODEL, api_key=os.environ["SecAI_OPENAI_API_KEY"])
    else:
        embeddings = GoogleGenerativeAIEmbeddings(model=EMBEDDING_MODEL, api_key=google_api)
        DB_FAISS_PATH = f'vectorstoreWithImagesGoogleEmb/db_faiss_{article}'

    db = FAISS.load_local(DB_FAISS_PATH, embeddings, allow_dangerous_deserialization=True)
    return db

#function to load the Google LLM
def load_llm():
    if (isGPT):
        from langchain_openai import ChatOpenAI
        
        llm = ChatOpenAI(
            temperature=0.7,
            max_tokens=150,
            model_name=LLM_MODEL,
            api_key=os.environ["SecAI_OPENAI_API_KEY"]        
        )
        return llm
    elif(not isGPT):

        from langchain_google_genai import GoogleGenerativeAI
        from langchain_google_genai import (
        HarmBlockThreshold,
        HarmCategory)

        llm = GoogleGenerativeAI(
            model=LLM_MODEL, 
            safety_settings={HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT: HarmBlockThreshold.BLOCK_NONE,
                            HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT: HarmBlockThreshold.BLOCK_NONE,
                            HarmCategory.HARM_CATEGORY_HATE_SPEECH: HarmBlockThreshold.BLOCK_NONE,
                            HarmCategory.HARM_CATEGORY_HARASSMENT: HarmBlockThreshold.BLOCK_NONE},
            
            api_key=google_api
        )

        return llm

#creating prompt template using langchain
def load_prompt():
    prompt = """
    You are an experienced security engineer analyzing the security articles describing cases of APT attacks. You need to answer the questions in the scope of the provided file as precise, accurate and short as possible.
    For each question just give me the answers straight without additional explanation of it. If the information is not mentioned answer with "Not mentioned". 
    Given below are the contents of the file and question of the user.
    context = {context}
    question = {question}
    """
    prompt = ChatPromptTemplate.from_template(prompt)
    return prompt

def format_docs(docs):
    return "\n\n".join(doc.page_content for doc in docs)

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
        "Threat Actor": [],
        "Threat Country": [],
        "Victims": [],
        "InitialVector": [],
        "Malware": [],
        "Timeline": [],
        "Target Sectors": []
    }

def main():
    global LLM_MODEL
    global EMBEDDING_MODEL
    global isGPT
    global isOpenEmb
    
    model_choose = input("Which llm model you plan to use?\nWrite GPT for GPT-4 Turbo or GEM for Gemini-1.5 Flash: ")
    if (model_choose.lower() == 'gpt'):
        LLM_MODEL = "gpt-4o"
        isGPT = True
    elif (model_choose.lower() == 'gem'):
        LLM_MODEL = "gemini-1.5-flash-latest"
        isGPT = False
    else:
        print("Incorrect command. Try again\n")
        exit()
    print(f"The {LLM_MODEL} model was chosen.\n")
    
    emb_choose = input("Which embedding model you plan to use?\nWrite OPEN for OpenAI Embedding or Google for Google Embedding: ")
    if (emb_choose.lower() == 'open'):
        EMBEDDING_MODEL = "text-embedding-3-large"
        isOpenEmb = True
    elif (emb_choose.lower() == 'google'):
        EMBEDDING_MODEL = 'models/embedding-001'
        isOpenEmb = False
    else:
        print("Incorrect command. Try again\n")
        exit()
    print(f"The {EMBEDDING_MODEL} Embedding model was chosen.\n")
    
    contents = pd.read_csv(CSV_FILE)
    output_file = "ArticlesDataset/LLM_Answered_MergedArticles_IOCParsed_MAIN.csv"
    # Determine starting index
    
    if os.path.exists(output_file) and os.path.getsize(output_file) > 0:
        output_df = pd.read_csv(output_file)
        start_index = output_df.shape[0]
        print(f"Resuming from index {start_index}")
    else:
        output_df = pd.DataFrame()
        start_index = 0
        print("Starting processing from the beginning")

    cnt = 0
    batch_answers = initialize_all_answers()  # Reset batch answers for each batch
    
    total_articles = len(contents)
    for i in (progress_bar := tqdm(range(start_index, total_articles))):
        # if (len(output_df) > 0):
        #     i = output_df[-1:].index.values.astype(int)[0]+1
        article = contents['Filename'][i]
        progress_bar.set_description(f'Processing {article}')
        
        knowledgeBase=load_knowledgeBase(article)
        llm=load_llm()
        prompt=load_prompt()
        
        # List of questions to automatically process
        questions = [
            "What are the initial attack vectors described in this report?",
            "Which specific malware, tool names, of software frameworks are used in the attack from this report?",
            f"Analyze the following dates extracted from an article discussing an APT attack. Identify the start and end dates of the attack timeline,\
            considering the dates provided may indicate various stages of the attack. Return the start date as the earliest reference to attack activity and the end date as the latest reference \
            of activity specific to the attack. All Dates from article: {contents['All Dates'][i]}. Additionally, the article's publication date is provided for context: {contents['Date'][i]}",
            "Identify the targeted sectors in this document. Group them into one of followings: \
            Government and defense agencies, Corporations and Businesses, Defense, Financial institutions (e.g., banks, payment systems), \
            Healthcare (e.g., hospitals, pharmaceutical companies), Energy and utilities (e.g., oil and gas, power grids), Cloud/IoT services (software companies),\
            Manufacturing (e.g., automotive, aerospace), Education and research institutions, Media and entertainment companies, Critical infrastructure (e.g., transportation, communication networks),\
            Non-Governmental Organizations (NGOs) and Nonprofits, Individuals"
        ]

        answers = []
        batch_size = 5
        for question in questions:
            if question:
                try:
                    
                    #question = question.encode('utf-16', 'surrogatepass').decode('utf-16', 'ignore')
                    # Simulate user query for each question
                    similar_embeddings = knowledgeBase.similarity_search(question)
                    if (isOpenEmb):
                        similar_embeddings = FAISS.from_documents(documents=similar_embeddings, embedding=OpenAIEmbeddings(model=EMBEDDING_MODEL, api_key=os.environ["SecAI_OPENAI_API_KEY"]))
                    else:
                        similar_embeddings = FAISS.from_documents(documents=similar_embeddings, embedding=GoogleGenerativeAIEmbeddings(model=EMBEDDING_MODEL, api_key=google_api))
                    
                    retriever = similar_embeddings.as_retriever()
                    rag_chain = (
                        {"context": retriever | format_docs, "question": RunnablePassthrough()}
                        | prompt
                        | llm
                        | StrOutputParser()
                    )
                    
                    try:
                        response = rag_chain.invoke(question)
                        answers.append(response)
                    except Exception as e:
                        print(f"Failed to process question '{question}': {e}")
                        answers.append("Error processing question")
                        exit()
                    #time.sleep(5)  # Sleep for 5 seconds after each request
                except Exception as e:
                    print(f"{e} Error has occured for {article}\nReplacing its answer with error msg.")
                    answers.append(f"Error {e} has occured")
      
        batch_answers["Date"].append(contents["Date"][i])
        batch_answers["Filename"].append(contents["Filename"][i])
        batch_answers["Title"].append(contents["Title"][i])
        batch_answers["Download Url"].append(contents["Download Url"][i])
        batch_answers["Source"].append(contents["Source"][i])
        batch_answers["CVE"].append(contents["CVE"][i])
        batch_answers["MITRE_ID"].append(contents["MITRE_ID"][i])
        batch_answers["YARA"].append(contents["YARA"][i])
        batch_answers["Threat Actor"].append(contents["Threat Actor"][i])
        batch_answers["Threat Country"].append(contents["Threat Country"][i])
        batch_answers["Victims"].append(contents["Victims"][i])
        batch_answers["InitialVector"].append(answers[0])
        batch_answers["Malware"].append(answers[1])
        batch_answers["Timeline"].append(answers[2])
        batch_answers["Target Sectors"].append(answers[3])
        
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
            output_df.to_csv(output_file, index=False)
            batch_answers = initialize_all_answers()
    
    if cnt > 0:
        new_answers_df = pd.DataFrame(batch_answers)
        output_df = pd.concat([output_df, new_answers_df], ignore_index=True)
        output_df.to_csv(output_file, index=False)
    
    #contents.to_csv(output_file, index=False)

if __name__=='__main__':
    main()