# LAB 19 : Snake – Résolution détaillée étape par étape (PwnSec CTF 2024 Mobile Hard)

---

# Objectif du challenge

-L’application Android implémente plusieurs mécanismes de protection anti-reverse (détection de root, détection d’émulateur et détection de Frida via la librairie native). Elle lit un fichier YAML depuis le stockage externe et le parse en utilisant une version vulnérable de SnakeYAML (probablement la version 1.33, vulnérable à CVE-2022-1471).

-L’objectif est d’exploiter cette vulnérabilité de désérialisation unsafe pour instancier une classe cachée nommée BigBoss. Cette classe charge une librairie native et, lorsqu’elle reçoit la bonne chaîne en paramètre, appelle une fonction JNI qui génère et affiche le flag dans les logs Android (logcat).
Contrairement à FireStorm, Frida ne peut pas être utilisé ici à cause des détections natives. La solution repose sur du patching statique de l’APK et une payload de désérialisation YAML.

-Niveau : Hard

-Techniques principales : Analyse statique approfondie (Jadx + apktool), patching Smali pour bypasser les anti-debug/anti-root, exploitation de désérialisation SnakeYAML (CVE-2022-1471), utilisation d’Intent via ADB, et récupération du flag via logcat.

## Synthèse

L’APK combine des contrôles anti-reverse (root, émulateur, Frida en natif) avec la lecture d’un YAML externe parsé par une version vulnérable de SnakeYAML (**CVE-2022-1471**). L’exploitation consiste à contourner ces garde-fous par patching statique, puis à forcer l’instanciation de la classe cachée `BigBoss` pour déclencher le JNI et récupérer le flag dans logcat.

Frida n’est pas viable ici (détection native) : la voie retenue est **apktool + Ghidra + payload YAML + Intent ADB**.

| Élément | Détail |
|--------|--------|
| Fichier cible | `/sdcard/snake/Skull_Face.yml` |
| Déclencheur | Intent extra `SNAKE` = `BigBoss` |
| Paramètre JNI | `Snaaaaaaaaaaaaaake` |
| Flag obtenu | `PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}` |

---

## Matériel

- **Hôte :** Windows 10  
- **Émulateur :** Android Studio AVD, API 28 (9.0), x86_64, sans Google Play  
- **Outils :** `jadx-gui`, `apktool`, `uber-apk-signer`, `adb`, Ghidra, Python 3  

---

## Partie 1 — Comprendre le binaire avant toute modification

### Lecture Java (Jadx)

Après ouverture de l’APK dans Jadx, le comportement utile se résume ainsi :

- `MainActivity` attend l’extra Intent `SNAKE` avec la valeur `BigBoss`.
- Si la condition est remplie, l’app lit `/sdcard/snake/Skull_Face.yml` et le passe à SnakeYAML.
- `BigBoss` charge `libsnake.so` et appelle `stringFromJNI()` lorsque le constructeur reçoit `Snaaaaaaaaaaaaaake`.
- Côté défense Java : `checkForDangerousBinaries`, `checkForRootManagementApps`, `checkForRootShell`, `checkForWritableSystem`, `isDeviceRooted`.

### Décompilation Smali (apktool)

Pour préparer les patches, j’ai décompilé l’APK et ciblé `MainActivity.smali` :

```bash
apktool d snake.apk -o snake_smali
cd snake_smali/smali/com/pwnsec/snake/
```

Repérage des checks dans le Smali :

```powershell
Select-String -Pattern "checkFor|isDevice|isEmulator|frida" -Path MainActivity.smali
```

---

## Partie 2 — Neutraliser les protections (Java puis natif)

Les contournements se font en deux couches : d’abord le bytecode Smali, ensuite la bibliothèque `.so`.

### Couche Java — script `patch.ps1`

Un script PowerShell force chaque méthode de détection à renvoyer `false` (`0x0`) :

```powershell
.\patch.ps1
```

### Couche native — `search_frida_in_file` dans Ghidra

Dans `lib/x86_64/libsnake.so`, la fonction `search_frida_in_file` bloque l’analyse dynamique. Sous Ghidra (offset fichier **0x64d30**), j’ai patché le prologue pour un retour immédiat à zéro (`xor eax, eax` / `ret`) :

```python
src = r'C:\Users\HP\Downloads\snake_smali\lib\x86_64\libsnake.so'
data = bytearray(open(src, 'rb').read())
file_off = 0x64d30
data[file_off:file_off+7] = b'\x31\xc0\xc3\x90\x90\x90\x90'
open(src, 'wb').write(data)
```

---

## Partie 3 — Rebuild, signature et installation

Une fois les deux couches patchées, reconstruction et déploiement sur l’émulateur `emulator-5556` :

```powershell
apktool b snake_smali -o snake_patched.apk
java -jar uber-apk-signer.jar -a snake_patched.apk
adb -s emulator-5556 install snake_patched-aligned-debugSigned.apk
```

---

## Partie 4 — Exploitation CVE-2022-1471 et récupération du flag

### Chaîne attendue par l’application

```text
Intent (SNAKE=BigBoss)
  → lecture de Skull_Face.yml
  → désérialisation SnakeYAML (instanciation arbitraire)
  → BigBoss("Snaaaaaaaaaaaaaake") + appel JNI
  → flag dans logcat (tag BigBoss)
```

### Payload et permissions

Contenu du YAML placé sur le stockage externe :

```yaml
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
```

```powershell
adb -s emulator-5556 shell mkdir -p /sdcard/snake
Set-Content -Path "Skull_Face.yml" -Value '!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]'
adb -s emulator-5556 push Skull_Face.yml /sdcard/snake/Skull_Face.yml
adb -s emulator-5556 shell pm grant com.pwnsec.snake android.permission.READ_EXTERNAL_STORAGE
```

### Lancement et lecture logcat

```powershell
adb -s emulator-5556 shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss
adb -s emulator-5556 logcat | Select-String -Pattern "PWNSEC|BigBoss" -CaseSensitive:$false
```

L’UI affiche l’écran thème Metal Gear Solid ; le flag apparaît sous la forme :

```text
D BigBoss: PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

---

## Bilan technique

| Vecteur | Comment il a été traité |
|--------|-------------------------|
| **CVE-2022-1471** | Tag global YAML → instanciation de `BigBoss` |
| Anti-tamper Java/Smali | Patch statique via `patch.ps1` |
| Anti-Frida natif | Patch binaire de `search_frida_in_file` |

---

## Note personnelle

J’ai d’abord cartographié les contrôles (Jadx + Smali), puis retiré les blocages un par un avant de m’appuyer sur la faille de parsing pour atteindre le code JNI — sans instrumentation dynamique, uniquement par modification de l’APK et du fichier YAML externe.

## Réalisé par :
 NIAMA NAFTAOUI