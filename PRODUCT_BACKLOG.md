# Product Backlog - Legit-Lab : analyse ML des fichiers PE (.exe / .dll)

| | |
|---|---|
| Projet | Contribution open source à Legit-Lab (https://github.com/Elouzi-art/legit-lab) |
| Source pédagogique | *Hands-On Artificial Intelligence for Cybersecurity* (Packt), Chapitre 4 : détection de malwares |
| Méthode | Scrum, 4 sprints d'une semaine |
| Équipe | 4 contributeurs; chacun entraîne un modèle, puis les modèles sont intégrés dans Legit-Lab |
| Version | 1.1 - 2 décembre 2026 |
| Backlog | 26 user stories, 122 points (dont 91 points planifiés sur 4 sprints) |

## 1. Vision produit

> Permettre à un utilisateur de Legit-Lab de déposer un exécutable Windows (.exe ou .dll) et d'obtenir, sans jamais l'exécuter, une analyse statique éclairée par plusieurs modèles de machine learning, avec des résultats compréhensibles et leurs limites.

### Ce que fournit le Chapitre 4

| Ressource | Contenu |
|---|---|
| `datasets/MalwareArtifacts.csv` | 137 444 échantillons; 8 caractéristiques PE (AddressOfEntryPoint, MajorLinkerVersion, MajorImageVersion, MajorOperatingSystemVersion, DllCharacteristics, SizeOfStackReserve, NumberOfSections, ResourceSize) et l'étiquette `legitimate` (1 = légitime) |
| `sources/extract_artifacts.py` | Extraction des caractéristiques avec pefile (écrit en Python 2) |
| Decision Tree Malware Detector | Arbre de décision sur 2 caractéristiques (AddressOfEntryPoint, DllCharacteristics) |
| Random Forest Malware Classifier | Forêt aléatoire de 50 arbres sur les mêmes 2 caractéristiques |
| K-means malware clustering | Clustering sur 4 caractéristiques, coefficient de silhouette |
| `hidden_markov_example.py` | Exemple jouet de modèle de Markov caché (forward et Viterbi) |

### Constats qui orientent le backlog

| Constat | Conséquence |
|---|---|
| Environ 104 774 lignes sur 137 444 sont des doublons exacts : avec un découpage aléatoire, les scores sont gonflés. | D2 : dédupliquer avant le découpage; Q2 : suivre aussi les faux positifs. |
| Classes déséquilibrées : environ 30 % de légitimes, 70 % de malveillants. | D2 et M2 : documenter, utiliser `class_weight`; Q2 : privilégier F1 et ROC-AUC. |
| Les notebooks n'utilisent que 2 des 8 caractéristiques. | M1 à M3 : entraîner sur les 8 caractéristiques. |
| Mesures préliminaires (découpage aléatoire, doublons inclus) : environ 96 % d'exactitude avec 2 caractéristiques, environ 99 % avec 8. | Valeurs optimistes tant que D2 n'est pas fait. |
| Le script d'extraction est en Python 2 et le dataset ne contient aucun binaire. | D1 : réécrire en Python 3 et reproduire exactement les 8 champs. |
| Le HMM exige des séquences d'observations; le CSV n'en contient pas. | D5 : extraire les séquences d'imports; M4 : constituer un corpus étiqueté (voir risques). |

## 2. Équipe et organisation Scrum

| Membre | Modèle à entraîner | Responsabilité principale |
|---|---|---|
| Haytam | K-means (M3) | Prétraitement, choix de K, silhouette score et interprétation des clusters |
| Elheyan | Arbre de décision (M1) | Entraînement, contrôle du surapprentissage et évaluation |
| Salmane | Modèle de Markov caché, HMM (M4) | Séquences d'imports PE, entraînement, évaluation et intégration HMM |
| Bilal | Forêt aléatoire (M2) | Entraînement, gestion du déséquilibre et évaluation |

Le HMM travaille sur des séquences : il s'appuie sur la séquence des fonctions importées par le fichier, extraite statiquement (D5). Le gradient boosting, ajouté en extension, reste en backlog (M6).

**Cérémonies (sprint d'une semaine)** : Planning le lundi (1 h), Daily de 15 min, affinage le mercredi (30 min), Review le vendredi (45 min), Rétrospective le vendredi (30 min).

**Estimation** : story points (Fibonacci), vélocité visée d'environ 22 points par sprint. Priorités : **M** Must, **S** Should, **C** Could.

### Definition of Done

- [ ] Code relu par un autre contributeur via pull request (relecture croisée obligatoire)
- [ ] Tests unitaires passants et CI verte
- [ ] Pour un modèle : entraînement reproductible, métriques mesurées sur le split commun, modèle sauvegardé via l'interface commune
- [ ] Aucun exécutable ou échantillon malveillant ajouté au dépôt
- [ ] Critères d'acceptation validés par le Product Owner, documentation mise à jour

### Architecture cible

| Étape | Description | Stories |
|---|---|---|
| 1. Dépôt du fichier | Upload .exe ou .dll, contrôle d'extension, de signature MZ et de taille | I2, O2 |
| 2. Extraction | Lecture statique avec pefile, sans exécution | D1, D5 |
| 3. Prédiction | M1 à M3 sur les 8 caractéristiques, HMM sur la séquence d'imports, via l'interface commune | D3, M1 à M4 |
| 4. Agrégation | Modèle par défaut ou vote, intégration au verdict global | M5, I1, I3 |
| 5. Rapport | Caractéristiques, prédictions, probabilités et limites en FR, EN, AR | I4 |

## 3. Product Backlog complet

| ID | Epic | User story | Prio | SP | Sprint |
|---|---|---|---|---|---|
| D1 | Données et extraction | En tant que contributeur, je veux extraire d'un fichier .exe ou .dll les 8 caractéristiques PE du chapitre 4 avec pefile, après avoir vérifié que le fichier est un PE valide. | M | 5 | Sprint 1 |
| D2 | Données et extraction | En tant que contributeur, je veux un dataset propre (dédupliqué, classes documentées, séparation train/test sans fuite) partagé par les 4 membres. | M | 5 | Sprint 1 |
| D3 | Données et extraction | En tant que contributeur, je veux une interface commune pour tous les modèles afin de pouvoir les intégrer sans réécrire le code d'analyse. | M | 5 | Sprint 1 |
| D5 | Données et extraction | En tant que contributeur, je veux extraire statiquement la séquence ordonnée des fonctions importées (table d'imports) d'un PE pour alimenter le modèle de Markov caché. | S | 3 | Sprint 2 |
| D4 | Données et extraction | En tant qu'analyste, je veux des caractéristiques enrichies (entropie des sections, imports, indicateurs de packers) pour une meilleure détection. | S | 8 | Backlog |
| M1 | Modèles ML | En tant que contributeur 1, je veux entraîner et évaluer un arbre de décision sur les 8 caractéristiques (le notebook du chapitre n'en utilise que 2). | M | 5 | Sprint 2 |
| M2 | Modèles ML | En tant que contributeur 2, je veux entraîner et évaluer une forêt aléatoire sur les 8 caractéristiques. | M | 5 | Sprint 2 |
| M3 | Modèles ML | En tant que contributeur 3, je veux un modèle K-means pour détecter les fichiers atypiques, comme signal complémentaire aux modèles supervisés. | S | 3 | Sprint 2 |
| M4 | Modèles ML | En tant que contributeur 4, je veux entraîner un modèle de Markov caché (HMM, exemple du chapitre) sur des séquences de fonctions importées, avec un HMM par classe, pour classer un fichier selon la vraisemblance. | S | 5 | Sprint 2 |
| M5 | Modèles ML | En tant qu'équipe, je veux comparer les modèles et choisir un modèle par défaut, avec option de vote entre modèles. | M | 5 | Sprint 3 |
| M6 | Modèles ML | En tant qu'expérimentateur, je veux entraîner un modèle de gradient boosting (extension au-delà du chapitre) pour le comparer à la forêt aléatoire. | C | 5 | Backlog |
| I1 | Intégration Legit-Lab | En tant qu'utilisateur, je veux que Legit-Lab analyse un fichier PE avec les modèles entraînés, via un module pe_analysis.py à côté de pdf_analysis.py. | M | 8 | Sprint 3 |
| I2 | Intégration Legit-Lab | En tant qu'utilisateur, je veux déposer un fichier .exe ou .dll dans l'interface web. | M | 5 | Sprint 3 |
| I3 | Intégration Legit-Lab | En tant qu'utilisateur, je veux que le résultat PE soit intégré au verdict global de Legit-Lab. | M | 5 | Sprint 4 |
| I4 | Intégration Legit-Lab | En tant qu'utilisateur, je veux un rapport PE clair en français, anglais et arabe. | S | 5 | Sprint 4 |
| I5 | Intégration Legit-Lab | En tant qu'intégrateur, je veux un endpoint POST /api/analyze/pe. | S | 5 | Backlog |
| I6 | Intégration Legit-Lab | En tant qu'utilisateur, je veux le hash SHA-256 du fichier et sa vérification sur VirusTotal. | S | 5 | Backlog |
| I7 | Intégration Legit-Lab | En tant qu'utilisateur, je veux choisir le modèle utilisé dans l'interface. | C | 3 | Backlog |
| Q1 | Qualité | En tant que développeur, je veux des tests d'intégration de bout en bout (upload, analyse, rapport). | M | 5 | Sprint 4 |
| Q2 | Qualité | En tant qu'équipe, je veux un script d'évaluation commun et un tableau comparatif des modèles. | M | 5 | Sprint 3 |
| Q3 | Qualité | En tant qu'analyste, je veux évaluer la généralisation sur des PE hors dataset. | S | 5 | Backlog |
| Q4 | Qualité | En tant que développeur, je veux un pipeline CI (lint, pytest, build Docker). | M | 3 | Sprint 1 |
| O1 | Open source et sécurité | En tant que contributeur, je veux un guide de contribution et une politique de manipulation des échantillons. | M | 3 | Sprint 1 |
| O2 | Open source et sécurité | En tant qu'administrateur, je veux que l'analyse soit strictement statique et que les fichiers déposés soient détruits après usage. | M | 3 | Sprint 2 |
| O3 | Open source et sécurité | En tant qu'utilisateur Docker, je veux que les modèles soient embarqués dans l'image. | M | 3 | Sprint 4 |
| O4 | Open source et sécurité | En tant que contributeur, je veux une documentation et une démonstration finales avant la pull request de fusion. | M | 5 | Sprint 4 |

## 4. Planification des 4 sprints

| Sprint | Objectif | Points |
|---|---|---|
| Sprint 1 (semaine 1) | Poser les fondations : extraction PE, dataset propre, interface commune des modèles, cadre de contribution et CI. | 21 |
| Sprint 2 (semaine 2) | Entraîner les 4 modèles en parallèle (un par contributeur), extraire les séquences d'imports pour le HMM et sécuriser le traitement des fichiers. | 24 |
| Sprint 3 (semaine 3) | Intégrer l'analyse PE dans Legit-Lab (module, upload) et comparer les modèles pour choisir le modèle par défaut. | 23 |
| Sprint 4 (semaine 4) | Finaliser : verdict global, rapport multilingue, tests de bout en bout, Docker et documentation. | 23 |
| **Total** | | **91** |

Resp. : C1 à C4 désignent les contributeurs 1 à 4 (répartition proposée, à confirmer au Sprint Planning). Le Sprint 2 est légèrement au-dessus de la vélocité visée : K-means (3 points) est la story la plus légère.

### Sprint 1 - Semaine 1 (21 points)

**Objectif :** Poser les fondations : extraction PE, dataset propre, interface commune des modèles, cadre de contribution et CI.

#### D1 - Extraction des caractéristiques PE (5 SP, C1)

*En tant que contributeur, je veux extraire d'un fichier .exe ou .dll les 8 caractéristiques PE du chapitre 4 avec pefile, après avoir vérifié que le fichier est un PE valide.*

Critères d'acceptation :

- [ ] Module pe_features.py en Python 3 (le script d'origine extract_artifacts.py est en Python 2)
- [ ] Retourne les 8 champs dans l'ordre du dataset
- [ ] Rejette proprement les fichiers non PE ou corrompus (signatures MZ et PE)
- [ ] Testé sur au moins 5 PE inoffensifs

#### D2 - Dataset propre et split commun (5 SP, C2)

*En tant que contributeur, je veux un dataset propre (dédupliqué, classes documentées, séparation train/test sans fuite) partagé par les 4 membres.*

Critères d'acceptation :

- [ ] Le CSV d'origine contient 137 444 lignes dont environ 104 774 doublons : doublons supprimés avant le split
- [ ] Répartition des classes documentée (environ 30 % légitimes)
- [ ] Split fixe (random_state) partagé
- [ ] Script de préparation reproductible

#### D3 - Interface commune des modèles (5 SP, C3)

*En tant que contributeur, je veux une interface commune pour tous les modèles afin de pouvoir les intégrer sans réécrire le code d'analyse.*

Critères d'acceptation :

- [ ] Classe de base avec train(), predict() et predict_proba()
- [ ] Sauvegarde joblib avec métadonnées (version scikit-learn, caractéristiques, date, métriques)
- [ ] Arborescence ml/train, ml/models, ml/eval
- [ ] Exemple fonctionnel avec un modèle jouet

#### Q4 - Pipeline CI (3 SP, C4)

*En tant que développeur, je veux un pipeline CI (lint, pytest, build Docker).*

Critères d'acceptation :

- [ ] Workflow GitHub Actions sur push et pull request
- [ ] Fusion bloquée si la CI échoue
- [ ] Badge dans le README

#### O1 - CONTRIBUTING et politique d'échantillons (3 SP, C4)

*En tant que contributeur, je veux un guide de contribution et une politique de manipulation des échantillons.*

Critères d'acceptation :

- [ ] CONTRIBUTING.md (branches, pull requests, relecture croisée obligatoire)
- [ ] Règle explicite : aucun binaire malveillant dans le dépôt (seules les caractéristiques et séquences extraites sont versionnées), analyse statique uniquement, jamais d'exécution
- [ ] Conseils d'isolation (VM) pour qui manipule des échantillons

### Sprint 2 - Semaine 2 (24 points)

**Objectif :** Entraîner les 4 modèles en parallèle (un par contributeur), extraire les séquences d'imports pour le HMM et sécuriser le traitement des fichiers.

#### D5 - Extraction des séquences d'imports (3 SP, C4)

*En tant que contributeur, je veux extraire statiquement la séquence ordonnée des fonctions importées (table d'imports) d'un PE pour alimenter le modèle de Markov caché.*

Critères d'acceptation :

- [ ] Fonction dans pe_features.py qui retourne la liste ordonnée des imports (DLL et fonction) avec pefile, sans exécution
- [ ] Vocabulaire limité aux N imports les plus fréquents, le reste regroupé en un symbole inconnu
- [ ] Fichier sans imports géré
- [ ] Script de constitution du corpus (séquences uniquement, aucun binaire dans le dépôt)
- [ ] Testé sur 5 PE inoffensifs

#### M1 - Arbre de décision (5 SP, C1)

*En tant que contributeur 1, je veux entraîner et évaluer un arbre de décision sur les 8 caractéristiques (le notebook du chapitre n'en utilise que 2).*

Critères d'acceptation :

- [ ] Script ml/train/train_decision_tree.py reproductible
- [ ] Recherche d'hyperparamètres (profondeur, min_samples_leaf)
- [ ] Précision, rappel et F1 sur le jeu de test commun
- [ ] Règles de décision exportées (explicabilité)
- [ ] Modèle sauvegardé via l'interface D3
- [ ] Tests unitaires

#### M2 - Forêt aléatoire (5 SP, C2)

*En tant que contributeur 2, je veux entraîner et évaluer une forêt aléatoire sur les 8 caractéristiques.*

Critères d'acceptation :

- [ ] Script reproductible
- [ ] Réglage de n_estimators et class_weight (classes déséquilibrées)
- [ ] Importance des caractéristiques exportée
- [ ] Temps d'inférence mesuré
- [ ] Modèle sauvegardé via D3
- [ ] Tests unitaires

#### M3 - K-means (non supervisé) (3 SP, C3)

*En tant que contributeur 3, je veux un modèle K-means pour détecter les fichiers atypiques, comme signal complémentaire aux modèles supervisés.*

Critères d'acceptation :

- [ ] Clustering testé pour plusieurs valeurs de k
- [ ] Coefficient de silhouette et pureté des clusters par rapport aux étiquettes
- [ ] Usage défini comme signal d'anomalie et non comme verdict seul
- [ ] Centroïdes et normalisation sauvegardés via D3

#### M4 - Markov caché (HMM) (5 SP, C4)

*En tant que contributeur 4, je veux entraîner un modèle de Markov caché (HMM, exemple du chapitre) sur des séquences de fonctions importées, avec un HMM par classe, pour classer un fichier selon la vraisemblance.*

Critères d'acceptation :

- [ ] Un HMM entraîné sur les séquences de fichiers légitimes et un sur celles de fichiers malveillants (hmmlearn, ou la bibliothèque hidden_markov du chapitre)
- [ ] Classification par comparaison des log-vraisemblances
- [ ] Nombre d'états et taille du vocabulaire réglés
- [ ] Évalué sur un jeu de séquences propre et à part (le CSV du chapitre ne contient aucune séquence)
- [ ] Modèle sauvegardé via D3
- [ ] Tests unitaires

#### O2 - Analyse statique et fichiers temporaires (3 SP, C3)

*En tant qu'administrateur, je veux que l'analyse soit strictement statique et que les fichiers déposés soient détruits après usage.*

Critères d'acceptation :

- [ ] Aucun fichier déposé n'est exécuté
- [ ] Nom de fichier aléatoire en stockage temporaire
- [ ] Suppression garantie même en cas d'erreur
- [ ] Délai maximal d'analyse
- [ ] Vérifié par test

### Sprint 3 - Semaine 3 (23 points)

**Objectif :** Intégrer l'analyse PE dans Legit-Lab (module, upload) et comparer les modèles pour choisir le modèle par défaut.

#### M5 - Comparaison et choix du modèle (5 SP, C4)

*En tant qu'équipe, je veux comparer les modèles et choisir un modèle par défaut, avec option de vote entre modèles.*

Critères d'acceptation :

- [ ] Rapport de comparaison
- [ ] Choix justifié (faux positifs, rappel, explicabilité, vitesse)
- [ ] Vote majoritaire optionnel entre M1 et M2
- [ ] Le HMM, évalué sur ses propres séquences, est présenté à part car non comparable directement aux modèles entraînés sur le CSV

#### I1 - Module pe_analysis.py (8 SP, C1)

*En tant qu'utilisateur, je veux que Legit-Lab analyse un fichier PE avec les modèles entraînés, via un module pe_analysis.py à côté de pdf_analysis.py.*

Critères d'acceptation :

- [ ] Fonction analyze_pe(path) retournant : caractéristiques, prédiction et probabilité par modèle, verdict, indicateurs
- [ ] Modèles chargés une seule fois
- [ ] Erreurs gérées
- [ ] Testé sur les PE de test

#### I2 - Upload .exe et .dll (5 SP, C2)

*En tant qu'utilisateur, je veux déposer un fichier .exe ou .dll dans l'interface web.*

Critères d'acceptation :

- [ ] Formulaire dans index.html
- [ ] Contrôle de l'extension et de la signature MZ
- [ ] Taille maximale (ex. 20 Mo)
- [ ] Limitation de débit
- [ ] Messages d'erreur clairs

#### Q2 - Évaluation commune (5 SP, C3)

*En tant qu'équipe, je veux un script d'évaluation commun et un tableau comparatif des modèles.*

Critères d'acceptation :

- [ ] Précision, rappel, F1, ROC-AUC et matrice de confusion pour chaque modèle
- [ ] Taux de faux positifs (fichier légitime classé malveillant) mis en évidence
- [ ] Tableau comparatif généré automatiquement

### Sprint 4 - Semaine 4 (23 points)

**Objectif :** Finaliser : verdict global, rapport multilingue, tests de bout en bout, Docker et documentation.

#### I3 - Intégration au verdict global (5 SP, C1)

*En tant qu'utilisateur, je veux que le résultat PE soit intégré au verdict global de Legit-Lab.*

Critères d'acceptation :

- [ ] Résultat PE pondéré avec les autres couches de Legit-Lab
- [ ] Score de confiance
- [ ] Règle de pondération documentée

#### I4 - Rapport PE FR, EN, AR (5 SP, C2)

*En tant qu'utilisateur, je veux un rapport PE clair en français, anglais et arabe.*

Critères d'acceptation :

- [ ] Report.html affiche les caractéristiques, la prédiction de chaque modèle avec sa probabilité, et un avertissement sur les limites et faux positifs
- [ ] Textes ajoutés dans i18n.py pour les 3 langues

#### Q1 - Tests d'intégration PE (5 SP, C3)

*En tant que développeur, je veux des tests d'intégration de bout en bout (upload, analyse, rapport).*

Critères d'acceptation :

- [ ] Test automatisé upload vers rapport
- [ ] Cas : PE valide, fichier non PE, PE corrompu, fichier trop volumineux
- [ ] Exécutés dans la CI

#### O3 - Modèles dans l'image Docker (3 SP, C4)

*En tant qu'utilisateur Docker, je veux que les modèles soient embarqués dans l'image.*

Critères d'acceptation :

- [ ] Artefacts .joblib versionnés ou produits au build
- [ ] Version de scikit-learn identique à requirements.txt (1.5.2)
- [ ] Dépendance du HMM (hmmlearn) ajoutée et épinglée dans requirements.txt
- [ ] L'image démarre et analyse un PE sans réentraînement

#### O4 - Documentation, démo, PR finale (5 SP, Tous)

*En tant que contributeur, je veux une documentation et une démonstration finales avant la pull request de fusion.*

Critères d'acceptation :

- [ ] README et ml/README mis à jour (fonctionnement, entraînement reproductible, limites : dataset ancien, 8 caractéristiques seulement, fichiers packés, faux positifs)
- [ ] Démonstration en Sprint Review
- [ ] Pull request relue

## 5. Risques et dépendances

| Risque | Impact | Parade |
|---|---|---|
| Scores trop optimistes à cause des doublons | Fausse confiance, faux positifs en usage réel | D2 avant tout entraînement; Q2 suit les faux positifs; limites documentées (O4) |
| Extraction différente de celle du dataset | Prédictions incohérentes | D1 vérifie les 8 champs dans le même ordre |
| Version de scikit-learn différente entre entraînement et Docker | Modèle illisible | Métadonnées de version (D3); O3 fixe 1.5.2 |
| Fichiers hostiles envoyés à l'application | Risque pour le serveur | Analyse statique, fichiers temporaires, limites de taille et de débit (O2, I2) |
| Échantillons malveillants manipulés par les contributeurs | Risque pour les machines et le dépôt | Politique O1 : aucun binaire dans le dépôt, VM isolée |
| Conflits de fusion à 4 contributeurs | Perte de temps | Un fichier par modèle, interface commune (D3), relecture croisée |
| Licence du dépôt Packt et du dataset | Redistribution impossible | Vérifier les licences et citer les sources avant de republier |
| Pas de corpus étiqueté de séquences d'imports pour le HMM | M4 ne peut pas être entraîné ni évalué correctement | Choisir la source du corpus dès le début du sprint 2 (jeux de données publics de recherche, fichiers légitimes de sa propre machine); repli : HMM expérimental, exclu du verdict par défaut |
| HMM non comparable aux 3 autres modèles | Choix du modèle par défaut biaisé | M5 compare le HMM à part, sur ses propres séquences |
| Dataset ancien, 8 caractéristiques, fichiers packés | Détection limitée | Limites affichées dans le rapport (I4); D4 et Q3 en backlog |

## 6. Stories conservées en backlog

| ID | Story | Prio | SP |
|---|---|---|---|
| D4 | En tant qu'analyste, je veux des caractéristiques enrichies (entropie des sections, imports, indicateurs de packers) pour une meilleure détection. | S | 8 |
| M6 | En tant qu'expérimentateur, je veux entraîner un modèle de gradient boosting (extension au-delà du chapitre) pour le comparer à la forêt aléatoire. | C | 5 |
| I5 | En tant qu'intégrateur, je veux un endpoint POST /api/analyze/pe. | S | 5 |
| I6 | En tant qu'utilisateur, je veux le hash SHA-256 du fichier et sa vérification sur VirusTotal. | S | 5 |
| I7 | En tant qu'utilisateur, je veux choisir le modèle utilisé dans l'interface. | C | 3 |
| Q3 | En tant qu'analyste, je veux évaluer la généralisation sur des PE hors dataset. | S | 5 |

Total : 31 points.
