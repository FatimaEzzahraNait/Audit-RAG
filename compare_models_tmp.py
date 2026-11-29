import ollama
import time
from backend.prompts import GENERAL_PROMPT

models = ["qwen2.5:3b", "llama3.2:3b", "phi3:latest"]
question = "Qu est-ce que CodeQL et a quoi sert-il ?"

for model in models:
    print("\n" + "=" * 60)
    print("MODELE :", model)
    print("=" * 60)

    start = time.time()

    try:
        result = ollama.generate(
            model=model,
            prompt=GENERAL_PROMPT + "\n\nQUESTION : " + question,
            options={"temperature": 0},
            stream=False
        )

        print(result["response"])
        print("\nTemps : %.2f secondes" % (time.time() - start))

    except Exception as e:
        print("ERREUR :", e)
