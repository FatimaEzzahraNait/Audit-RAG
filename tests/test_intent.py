from backend.intent import classify_intent


# Historique d'une conversation où un audit PW.7.2 vient d'être fait
HISTORY = [
    {"role": "user", "content": "Analyse PW.7.2"},
    {"role": "assistant", "content": "Rapport d'audit PW.7.2 ..."},
]

# (question, avec_historique, intention_attendue)
TESTS = [
    # Questions générales
    ("Qu est-ce que CodeQL ?", False, "general"),
    ("Qu\u2019est-ce que CodeQL ?", False, "general"),
    ("Quelle est la différence entre SAST et DAST ?", False, "general"),
    ("Explique CodeQL", False, "general"),
    ("Pourquoi utilise-t-on CodeQL ?", True, "general"),

    # Questions documentaires
    ("Explique le workflow codeql-analysis.yml", False, "document"),
    ("À quoi sert pr-compliance.yml ?", False, "document"),
    ("Résume le README.", False, "document"),

    # Questions d'audit
    ("Le depot respecte-t-il PW.7.2 ?", False, "audit"),
    ("CodeQL a-t-il été exécuté dans le dépôt ?", False, "audit"),
    ("Le workflow CodeQL est-il correctement configuré ?", False, "audit"),
    ("Identifie les écarts de sécurité du pipeline CodeQL", False, "audit"),

    # Questions de suivi
    ("Quelles preuves manquent encore ?", True, "followup"),
    ("Pourquoi l'exécution est-elle NON VÉRIFIÉE ?", True, "followup"),
    ("Que signifie NON VÉRIFIÉ ?", True, "followup"),
    ("Que dois-je collecter pour confirmer l'exécution ?", True, "followup"),
    ("Et pour PW.8.2 ?", True, "followup"),

    # Sans historique : pas de suivi possible
    ("Que signifie NON VÉRIFIÉ ?", False, "general"),
]


def main():
    passed = 0

    for question, with_history, expected in TESTS:
        obtained = classify_intent(
            question,
            HISTORY if with_history else None,
        )

        ok = obtained == expected
        passed += ok

        mark = "PASS" if ok else "FAIL"
        history_label = "hist" if with_history else "    "

        print(
            f"[{mark}] ({history_label}) {question}\n"
            f"        attendu={expected}  obtenu={obtained}"
        )

    print(f"\nRésultat : {passed}/{len(TESTS)} tests réussis")


if __name__ == "__main__":
    main()