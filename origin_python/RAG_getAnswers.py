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

CSV_FILE = "ArticlesDataset/MergedArticles_analyzed.csv"
LLM_MODEL = ""
EMBEDDING_MODEL = ""
isGPT = False
isOpenEmb = False
gemini_api_key = os.environ["GOOGLE_API_KEY"]
#gemini_api_key = "AIzaSyCtr_eyufnNU-Y-Dj6kappzCnGYIzO6wwc"

def load_knowledgeBase(article):
    DB_FAISS_PATH = ''
    if (isOpenEmb):
        DB_FAISS_PATH = f'vectorstoreFullOpenAI_EMB/db_faiss_{article}'
        embeddings = OpenAIEmbeddings(model=EMBEDDING_MODEL, api_key=os.environ["SecAI_OPENAI_API_KEY"])
    else:
        embeddings = GoogleGenerativeAIEmbeddings(model=EMBEDDING_MODEL, api_key=gemini_api_key)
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
            
            api_key=gemini_api_key
        )

        return llm

#creating prompt template using langchain
def load_prompt():
    prompt = """You are an experienced security engineer analyzing the security articles describing cases of APT attacks. You need to answer the questions in the scope of the provided file as precise, accurate and short as possible.
    For each question just give me the answers straight without additional explanation of it. If the information has multiple answers, make it comma-separated. If the information is not mentioned answer with "Not mentioned". 
    Given below are the contents of the file and question of the user.
    context = {context}
    question = {question}
    """
    prompt = ChatPromptTemplate.from_template(prompt)
    return prompt

def format_docs(docs):
    return "\n\n".join(doc.page_content for doc in docs)

def main():
    global LLM_MODEL
    global EMBEDDING_MODEL
    global isGPT
    global isOpenEmb
    
    model_choose = input("Which llm model you plan to use?\nWrite GPT for GPT-4 Turbo or GEM for Gemini-1.5 Flash: ")
    if (model_choose.lower() == 'gpt'):
        LLM_MODEL = "gpt-4-turbo"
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
    
    all_answers = {
        "Threat Actor": [],
        "Victims": [],
        "Zero-day": []
    }
    
    cnt = 0
    for i in (progress_bar := tqdm(range(len(contents)))):
        article = contents['Filename'][i]
        progress_bar.set_description(f'Processing {article}')
        
        knowledgeBase=load_knowledgeBase(article)
        llm=load_llm()
        prompt=load_prompt()
        
        # List of questions to automatically process
        questions = [
            "What is the name of a threat actor group?",
            "Which countries are being targeted?",
            "Was zero-day vulnerability used in this attack? Answer with TRUE or FALSE."
        ]
        
        answers = []
        for question in questions:
            if question:
                try:
                    # Simulate user query for each question
                    similar_embeddings = knowledgeBase.similarity_search(question)
                    if (isOpenEmb):
                        similar_embeddings = FAISS.from_documents(documents=similar_embeddings, embedding=OpenAIEmbeddings(model=EMBEDDING_MODEL, api_key=os.environ["SecAI_OPENAI_API_KEY"]))
                    else:
                        similar_embeddings = FAISS.from_documents(documents=similar_embeddings, embedding=GoogleGenerativeAIEmbeddings(model=EMBEDDING_MODEL, api_key=gemini_api_key))
                    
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
                    
                    time.sleep(5)  # Sleep for 5 seconds after each request
                except Exception as e:
                    print(f"{e} Error has occured for {article}\nReplacing its answer with error msg.")
                    answers.append(f"Eror {e} has occured")
                    
        all_answers['Threat Actor'].append(answers[0])
        all_answers['Victims'].append(answers[1])
        all_answers['Zero-day'].append(answers[2])
        
        cnt+=1
        if cnt == 10:
            cnt = 0
           
            num_answers = len(all_answers['Threat Actor'])
            df = contents.iloc[:num_answers].copy()
            
            df['LLM Threat Actor'] = all_answers['Threat Actor']
            df['LLM Victims'] = all_answers['Victims']
            df['LLM Zero-day'] = all_answers['Zero-day']
            df.to_csv('LLM_AnswersForMerged.csv', index=False)
    
    contents['LLM Threat Actor'] = all_answers['Threat Actor']
    contents['LLM Victims'] = all_answers['Victims']
    contents['LLM Zero-day'] = all_answers['Zero-day']
    contents.to_csv('LLM_AnswersForMerged.csv', index=False)

if __name__=='__main__':
    main()