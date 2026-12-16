# CMP421 lab progress

This repository holds the progress that students make in the CMP421 labs of Weeks 5 to 8, and the dashboard on which the
module team reads it. The lab PCs are wiped every day, so a student's progress is kept here: a student enters their student
ID at the start of a lab, the lab restores the work saved earlier, and every completed step is saved automatically.

## What is stored, and how it is protected

- **One file per student and week**, on the `data` branch, under `progress/`. The file name is a keyed hash (HMAC-SHA256)
  of the student ID, so it does not reveal the ID.
- **The contents are encrypted inside the lab VM** before they are sent. The week's progress (the steps completed, the
  answers written, the small result files) is compressed and encrypted with AES-256-GCM under a random key made for that
  save. That key is stored twice: encrypted with a key derived from the student ID and the lab's secret (PBKDF2-SHA256),
  which enables the lab to resume the student; and encrypted with the module team's public key (RSA-OAEP, 3072 bits),
  which enables the dashboard to read every student's progress.
- **The dashboard decrypts in the browser.** Its private key is published here only in encrypted form
  (`teacher-key.json`, PBKDF2-SHA256 with 600,000 iterations and AES-256-GCM); the teacher password unlocks it in the
  browser, and neither the password nor the decrypted progress leaves that computer.
- **No name, e-mail address or other personal detail is stored**; the student ID appears only inside the encrypted
  contents. The lab's secret and the key that writes to this repository are held in the lab VM, not here.

## Setting up (the module lecturer, once per term)

1. In `prototypes/week5`, run `bash run.sh progress-setup` and choose the teacher password. It writes the lab's secret and
   the public key to the workspace's `secrets/cmp421-progress/` and the encrypted private key to this folder.
2. On GitHub, create a fine-grained personal access token limited to this repository, with *Contents: Read and write*
   and an expiry after the end of term, and save it as `secrets/cmp421-progress/token`.
3. Run `bash publish.sh --reset-data` in this folder. It publishes the dashboard, empties the progress branch (saves made
   under earlier keys cannot be read) and turns on GitHub Pages.
4. Build the lab VM with the four files of `secrets/cmp421-progress/` in `/opt/cmp421/progress/`. Without them, the lab
   runs offline and progress is kept only in the record that the student downloads.

## Reading the dashboard

Open the repository's GitHub Pages address and enter the teacher password. The table shows, for each student ID, the steps
completed in each week and the time of the last save; a student ID opens the steps and the written answers. *Download CSV*
exports the table. GitHub may take up to five minutes to show the newest saves.

## Limits

A lab saves a student's progress at most once every ten minutes, at once when a week is completed, when the student
presses *Save now*, and when the lab VM shuts down; a class of 80 students therefore stays within GitHub's limit of 500
writes per hour. Every save is a commit, so an overwritten or deleted file can be restored from the branch's history.
Anyone who knows a student ID and holds the lab's secret can read that student's progress, which is why the secret is kept
in the lab VM only; a student ID is, in the same way, all a student needs to resume their work.
