-- BLOOM Seed Data — Al-Neelain University, Faculty of Pharmacy, Batch 18

INSERT OR IGNORE INTO universities (id, name, faculty) VALUES
  (1, 'Al-Neelain University', 'Faculty of Pharmacy');

INSERT OR IGNORE INTO batches (id, university_id, name) VALUES
  (1, 1, 'Batch 18');

INSERT OR IGNORE INTO semesters (id, batch_id, name, semester_number, academic_year, cover_url) VALUES
  (1, 1, 'Semester 5', 5, '2025 – 2026', ''),
  (2, 1, 'Semester 4', 4, '2024 – 2025', '');

INSERT OR IGNORE INTO subjects (id, semester_id, name, code, description, arabic_name, theory_hours, practical_hours, credit_hours) VALUES
  (1, 1, 'Pharmacology II', 'PHM 302', 'Autonomic, cardiovascular, and CNS pharmacology.', 'علم الأدوية 2', 3, 1, 3),
  (2, 1, 'Pharmacognosy II', 'PHM 306', 'Alkaloids, glycosides, and medicinal natural products.', 'عقاقير 2', 2, 2, 3),
  (3, 1, 'Pharmaceutical Chemistry', 'PHM 304', 'Medicinal chemistry and SAR of major drug classes.', 'كيمياء صيدلانية', 3, 1, 3),
  (4, 2, 'Biochemistry I', 'PHM 202', 'Enzymology, carbohydrate and lipid metabolism.', 'كيمياء حيوية 1', 3, 1, 3);

INSERT OR IGNORE INTO materials (id, subject_id, title, type, description, file_url, video_url, files_json, videos_json, checklist_json) VALUES
  (
    1, 1, 'Autonomic Nervous System Drugs', 'Lecture 01',
    'Cholinergic and adrenergic agonists/antagonists.',
    'https://drive.google.com/file/d/example-b18-lec1',
    'https://www.youtube.com/watch?v=8Kn6BVYLKd8',
    '[{"id":"f1","label":"Lecture 01 — Cholinergic & Adrenergic Slides (PDF)","url":"https://drive.google.com/file/d/example-b18-lec1","source":"Google Drive"}]',
    '[{"id":"v1","title":"ANS Pharmacology Overview","url":"https://www.youtube.com/watch?v=8Kn6BVYLKd8","videoId":"8Kn6BVYLKd8"}]',
    '["Read lecture slides","Review receptor subtypes","Complete practice quiz"]'
  ),
  (
    2, 1, 'Cardiovascular Pharmacology', 'Lecture 02',
    'Antihypertensives, diuretics, and heart failure therapy.',
    'https://drive.google.com/file/d/example-b18-lec2',
    '',
    '[{"id":"f2","label":"Antihypertensives Lecture PDF","url":"https://drive.google.com/file/d/example-b18-lec2","source":"Google Drive"}]',
    '[]',
    '["Compare ACEi vs ARBs"]'
  );

INSERT OR IGNORE INTO quizzes (id, subject_id, title) VALUES
  (1, 1, 'ANS Pharmacology Check');

INSERT OR IGNORE INTO quiz_questions (id, quiz_id, question, option_a, option_b, option_c, option_d, correct_answer) VALUES
  (1, 1, 'Which receptor mediates bronchodilation in smooth muscle?', 'Alpha-1', 'Beta-2', 'Muscarinic M3', 'Nicotinic Nm', 'B'),
  (2, 1, 'Pilocarpine is primarily used clinically as a:', 'Muscarinic agonist', 'Beta-blocker', 'Alpha-1 antagonist', 'ACE inhibitor', 'A');

INSERT OR IGNORE INTO calendar_events (id, date, title, type) VALUES
  (1, '2026-12-15', 'Pharmacology II Quiz 1', 'Exam'),
  (2, '2026-12-18', 'Pharmacognosy Lab Submission', 'Deadline');

INSERT OR IGNORE INTO chat_groups (id, name, description, photo) VALUES
  (1, 'Batch 18 Group Chat', 'Our study space: questions, lecture notes, photos and files.', '');
