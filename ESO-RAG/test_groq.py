import os

from dotenv import load_dotenv
from groq import Groq

load_dotenv()

api_key = os.getenv("GROQ_API_KEY")
model = os.getenv("GROQ_MODEL")

if not api_key:
    raise RuntimeError("GROQ_API_KEY is missing from .env")

if not model:
    raise RuntimeError("GROQ_MODEL is missing from .env")

client = Groq(api_key=api_key)

response = client.chat.completions.create(
    model=model,
    messages=[
        {
            "role": "user",
            "content": "Reply with exactly: Groq API connection successful."
        }
    ],
    temperature=0,
    max_tokens=50,
)

print(response.choices[0].message.content)