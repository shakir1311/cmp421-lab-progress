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
  contents. The lab's secret is held in the lab VM only; the key that writes to this repository is held in the lab VM and, encrypted under the teacher password, in `teacher-key.json`.

## Setting up (the module lecturer, once per term)

1. In `prototypes/week5`, run `bash run.sh progress-setup` and choose the teacher password. It writes the lab's secret and
   the public key to the workspace's `secrets/cmp421-progress/` and the encrypted private key to this folder.
2. On GitHub, create a fine-grained personal access token limited to this repository, with *Contents: Read and write*
   and an expiry after the end of term, and save it as `secrets/cmp421-progress/token`.
3. Run `python3 seal_token.py` in this folder. It adds the token to `teacher-key.json`, encrypted under the teacher password
   (AES-256-GCM, the same PBKDF2-SHA256 key as the private key), which enables the dashboard to delete progress. Run it
   again whenever the token or the teacher password is replaced.
4. Run `bash publish.sh --reset-data` in this folder. It writes `steps.json` (every step of the labs, from the lab's content,
   by `make_steps.py`), publishes the dashboard, empties the progress branch (saves made under earlier keys cannot be read)
   and turns on GitHub Pages.
5. Build the lab VM with the four files of `secrets/cmp421-progress/` in `/opt/cmp421/progress/`. Without them, the lab
   runs offline and keeps progress only on that PC, for the day.

## Using the dashboard

Open the dashboard at [https://shakir1311.github.io/cmp421-lab-progress/](https://shakir1311.github.io/cmp421-lab-progress/)
and enter the teacher password. *Stay signed in on this computer* retains the sign-in on that computer, so that the password
is not asked for again; *Sign out* removes it. The page reloads the progress every two minutes while it is open
(*Auto-refresh*), and always reads the newest saves.

- **Summary.** Five figures: the students with saved progress, the average share of steps completed, the students who
  finished Weeks 5 to 8, those who handed in the assessed work, and those active in the last seven days.
- **Completion by week.** For each week, the students who completed it, started it or have not started it. The assessed
  work is counted in Week 5 (its data, Tasks 1 and 2) and Week 8 (Task 3 and handing in), as on the lab page. A bar lists
  those students in the table.
- **Step completion.** For the chosen week, the share of students who completed each step, in the order of the lab, with
  the assessed steps last. A bar lists the students who have not completed that step. Each chart can also be shown as a
  table.
- **Students.** One row per student ID, with each week's progress, the overall progress and the time of the last save; the
  columns sort, and the list can be searched and filtered (an unfinished week, finished, inactive for seven days, handed in
  or not). *Steps* shows instead one column per step of the chosen week, ticked where the step is completed. *Export CSV*
  exports the rows shown, with every step as a column. A row opens the student's steps and written answers.
- **Deleting.** A student's panel, or *Delete selected* for the rows ticked, removes their saved weeks from the store as one
  commit, after the word DELETE is typed. *Undo* is offered for a minute afterwards, and the branch's history keeps every
  deleted file. A student whose lab is still open saves again within ten minutes and reappears. Commit messages never name
  a student.

`test_dashboard.mjs` tests the dashboard in a browser against the store: serve this folder with
`python3 -m http.server 8765 --bind 127.0.0.1`, then run `node test_dashboard.mjs <output folder>`, adding
`--delete <test ID>` to test deleting and undoing on a test student.

## Limits

A lab saves a student's progress at most once every ten minutes, at once when a week is completed, when the student
presses *Save now*, and when the lab VM shuts down; a class of 80 students therefore stays within GitHub's limit of 500
writes per hour. Every save is a commit, so an overwritten or deleted file can be restored from the branch's history.
Anyone who knows a student ID and holds the lab's secret can read that student's progress, which is why the secret is kept
in the lab VM only; a student ID is, in the same way, all a student needs to resume their work.
