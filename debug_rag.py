from backend.rag import debug_retrieval

question = (
    "Explique en détail le fichier "
    ".github/workflows/ci.yml, "
    "ses déclencheurs, ses jobs et ses étapes."
)

result = debug_retrieval(question)

print("\n========== DEBUG AUDITRAG ==========")

print("INTENT :", result["intent"])
print("FICHIER :", result["requested_file"])
print("NOMBRE DE RÉSULTATS :", result["retrieved_chunks"])

for item in result["results"]:

    print("\nSOURCE :", item["source_path"])
    print("TYPE :", item["source_type"])
    print("LIGNES :", item["line_info"])
    print("CONTENU :")
    print(item["document_preview"])

    print("MÉTADONNÉES :", item["metadata"])

print("\n====================================")