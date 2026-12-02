# Plan d'intégration PE/ML et construction de l'image Docker

## 1. Objectif

Ajouter à Legit-Lab une analyse statique de fichiers Windows PE (.exe, .dll) combinant quatre approches : K-Means, Decision Tree, Hidden Markov Model (HMM) et Random Forest.

Le livrable final est **une seule image Docker Legit-Lab** qui conserve les analyses URL/PDF actuelles et embarque le code ainsi que les artefacts des quatre modèles PE validés.

Aucun fichier PE soumis ne doit être exécuté. Aucun échantillon malveillant, jeu de données sous licence non vérifiée, secret ou clé API ne doit être intégré au dépôt ou à l'image.

## 2. Ressource de référence

- Livre : *Hands-On Artificial Intelligence for Cybersecurity*, Packt Publishing.
- Chapitre : [Chapter04 — Malware analysis and machine learning](https://github.com/PacktPublishing/Hands-On-Artificial-Intelligence-for-Cybersecurity/tree/master/Chapter04/).
- Dataset de référence : datasets/MalwareArtifacts.csv.
- Exemple HMM : hidden_markov_example.py.

Cette ressource est pédagogique et doit être adaptée. Avant toute réutilisation de code ou de données, vérifier la licence du dépôt, les licences des dépendances, la provenance du dataset et les conditions de redistribution. Ne pas recopier aveuglément les notebooks : certains scripts sont anciens (Python 2) et les exemples ne constituent pas un pipeline de production.

## 3. Répartition des contributions

| Contributeur | Module | Livrables attendus |
|---|---|---|
| Haytam | K-Means | Prétraitement, entraînement, choix/justification de K, silhouette score, interprétation des clusters et limites de l'approche non supervisée |
| Elheyan | Decision Tree | Pipeline d'entraînement, contrôle de profondeur et surapprentissage, métriques, matrice de confusion, modèle sérialisé |
| Salmane | HMM | Extraction de séquences d'observations à partir des imports PE, définition de la représentation séquentielle, entraînement/évaluation HMM, modèle sérialisé et limites |
| Bilal | Random Forest | Pipeline d'entraînement, gestion du déséquilibre, réglage des paramètres, métriques, importance des caractéristiques et modèle sérialisé |

Chaque contributeur travaille sur sa propre branche depuis develop, ouvre une PR vers develop et ne modifie pas directement main. Les noms ci-dessus sont les noms de l'équipe ; les assignations GitHub nécessitent les usernames GitHub exacts.

Branches recommandées :
- feature/LEGIT-<id>-kmeans-haytam
- feature/LEGIT-<id>-decision-tree-elheyan
- feature/LEGIT-<id>-hmm-salmane
- feature/LEGIT-<id>-random-forest-bilal

## 4. Contrat commun entre les modèles

Pour éviter quatre implémentations incompatibles, l'équipe doit figer un contrat avant l'entraînement :

1. **Caractéristiques numériques communes** : reproduire exactement les huit champs PE du chapitre, avec un ordre, un type et une politique de valeurs manquantes documentés.
2. **Séquence HMM séparée** : le CSV tabulaire ne contient pas de séquences. Le HMM doit utiliser une séquence déterministe et reproductible (par exemple les noms/symboles d'imports PE normalisés). Ne pas prétendre qu'un HMM est entraîné sur le CSV tabulaire seul.
3. **Prétraitement partagé** : même déduplication, même définition des labels, même séparation train/validation/test, même graine et même protocole d'évaluation pour les modèles supervisés.
4. **Sorties normalisées** : chaque adaptateur renvoie au minimum le nom du modèle, le résultat, un score/confidence seulement si sa signification est justifiée, les signaux utilisés et les limites.
5. **Artefacts versionnés** : chaque modèle est sauvegardé avec son préprocesseur, sa version de schéma de caractéristiques, ses paramètres et ses métriques. Le chargement en production ne doit pas entraîner le modèle.

Interface indicative :

~~~python
class PEModel:
    def load(self, model_dir): ...
    def predict(self, features, import_sequence=None): ...
~~~

K-Means est non supervisé : son cluster ne doit pas être présenté directement comme une probabilité malware. Il faut définir et documenter comment les clusters sont interprétés, ou le présenter comme signal d'anomalie complémentaire. Pour le HMM, l'équipe doit valider la disponibilité d'un corpus de séquences PE étiquetées ; l'exemple jouet du livre ne suffit pas à démontrer une capacité de classification malware.

## 5. Données, qualité et évaluation

- Auditer licence, provenance, date, schéma et signification du label (legitimate = 1 dans le dataset de référence).
- Dédupliquer **avant** le split et rechercher les doublons/fuites entre partitions.
- Faire un split stratifié pour les modèles supervisés, idéalement groupé par hash/famille/source si les métadonnées le permettent.
- Conserver un jeu de test final isolé ; ne pas ajuster les paramètres dessus.
- Documenter le déséquilibre des classes et comparer au minimum précision, rappel, F1 par classe, macro-F1, matrice de confusion et ROC-AUC lorsque cette métrique est applicable.
- Pour K-Means : documenter normalisation, choix de K, silhouette score et analyse des clusters ; ne pas comparer directement ses scores aux métriques supervisées.
- Pour HMM : documenter la construction du vocabulaire, la longueur des séquences, les séquences inconnues/vides, les états et la méthode de décision.
- Fixer les graines aléatoires et fournir un script d'entraînement reproductible.
- Ne pas publier de binaires PE ou de corpus malveillant dans Git. Fournir les instructions pour obtenir les données légalement, ou un petit jeu synthétique de tests non dangereux.

## 6. Architecture cible du dépôt

Proposition à valider avec la structure existante avant de déplacer des fichiers :

~~~text
app/
  pe_analysis.py
  ml/
    pe/
      __init__.py
      feature_extractor.py
      model_registry.py
      adapters/
        decision_tree.py
        random_forest.py
        kmeans.py
        hmm.py
      artifacts/
        manifest.json
        *.joblib
training/
  pe/
    prepare_dataset.py
    train_decision_tree.py
    train_random_forest.py
    train_kmeans.py
    train_hmm.py
    evaluate.py
    README.md
tests/
  test_pe_feature_extractor.py
  test_pe_models.py
  test_pe_upload.py
docs/
  PE_ML_DOCKER_INTEGRATION.md
~~~

Les scripts d'entraînement et les datasets ne sont pas nécessaires au fonctionnement de l'application. Les artefacts validés et leurs manifestes sont nécessaires à l'inférence. L'équipe doit adapter ces chemins à l'architecture réelle du dépôt plutôt que créer des doublons de modules.

## 7. Intégration dans l'application

1. Ajouter une extraction PE statique avec validation de signature, format, taille et erreurs de parsing.
2. Ne jamais appeler subprocess, lancer le binaire, charger ses bibliothèques ou exécuter son contenu.
3. Extraire les huit caractéristiques communes et, pour le HMM, la séquence d'imports.
4. Charger les quatre artefacts pré-entraînés depuis le répertoire d'artefacts.
5. Exécuter les adaptateurs indépendamment ; isoler les erreurs d'un modèle pour ne pas faire échouer toute l'analyse.
6. Produire une sortie structurée et explicable, en distinguant prédiction supervisée, cluster/anomalie et résultat HMM.
7. Ajouter l'analyse PE au rapport sans modifier le comportement URL/PDF existant.
8. Nettoyer les fichiers temporaires même en cas d'exception ; appliquer des limites de taille et des noms de fichiers générés côté serveur.

## 8. Construction de l'image Docker finale

Le Dockerfile actuel utilise python:3.12-slim, installe requirements.txt, copie app/ et construit le modèle URL avec generate_dataset.py et ml_model.py.

Le pipeline final devra :

1. **Verrouiller les dépendances** : ajouter uniquement les bibliothèques réellement nécessaires (par exemple pefile pour la lecture PE et une bibliothèque HMM validée si retenue), avec versions compatibles Python 3.12 et versions reproductibles.
2. **Construire les artefacts PE hors de l'image runtime** : exécuter les scripts d'entraînement dans un environnement de build contrôlé, à partir de données autorisées ; enregistrer les modèles et manifestes.
3. **Valider les artefacts** : vérifier qu'ils existent, qu'ils se chargent et que leur schéma correspond à la version attendue.
4. **Embarquer seulement le nécessaire** : copier le code d'inférence, les dépendances runtime et les artefacts finaux. Ne pas embarquer les datasets bruts, notebooks, caches, clés API ou fichiers PE de test.
5. **Conserver le modèle URL existant** : le build doit continuer à produire le modèle URL actuel et ne pas le remplacer par les modèles PE.
6. **Durcir l'image** : utilisateur non-root, répertoire temporaire contrôlé, permissions minimales, pas de secrets dans les layers, healthcheck fonctionnel et fichiers temporaires nettoyés.
7. **Tester l'image construite** : démarrage du conteneur, healthcheck, tests URL/PDF existants, tests PE valides/invalides, chargement des quatre modèles et absence de dépendance réseau pour l'inférence locale.
8. **Publier après validation** : tag immuable (version ou SHA), puis tag latest uniquement pour une version approuvée. Ne pas publier une image partiellement intégrée.

Commandes de validation locale (à adapter aux scripts définitifs) :

~~~bash
docker build --pull -t legit-lab:pe-ml-candidate .
docker run --rm -d --name legit-lab-test -p 5000:5000 legit-lab:pe-ml-candidate
docker inspect --format='{{.State.Health.Status}}' legit-lab-test
docker logs legit-lab-test
docker stop legit-lab-test
~~~

## 9. Gates obligatoires avant fusion et publication

- [ ] Licence du code et des données vérifiée et documentée.
- [ ] Schéma des huit caractéristiques et protocole de split communs validés.
- [ ] Quatre contributions intégrées via PR et revue croisée.
- [ ] Modèles entraînés de manière reproductible et métriques documentées.
- [ ] Tests unitaires des extracteurs et adaptateurs passants.
- [ ] Tests d'intégration URL/PDF/PE passants.
- [ ] Aucun échantillon malveillant, secret ou dataset non redistribuable dans l'image.
- [ ] Docker build et smoke tests réussis.
- [ ] Scan de vulnérabilités de l'image et des dépendances effectué.
- [ ] Documentation, limites et procédure de publication mises à jour.
- [ ] Fusion contrôlée vers main, puis publication d'un tag versionné.

## 10. Décisions encore nécessaires

- Confirmer les usernames GitHub de Haytam, Elheyan et Bilal pour créer les issues et assigner les tâches.
- Confirmer la licence et les conditions de redistribution du dataset Packt.
- Identifier un corpus de séquences d'imports PE étiquetées pour le HMM ; sans cela, le HMM reste expérimental et ne doit pas bloquer les autres modèles.
- Choisir le registre cible (Docker Hub existant ou GHCR) et définir qui possède les droits de publication.
- Vérifier la structure réelle du dépôt et ses tests avant d'ajouter les workflows CI/CD.
