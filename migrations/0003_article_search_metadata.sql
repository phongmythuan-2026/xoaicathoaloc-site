ALTER TABLE articles ADD COLUMN keywords TEXT NOT NULL DEFAULT '[]';
ALTER TABLE articles ADD COLUMN tags TEXT NOT NULL DEFAULT '[]';

UPDATE articles
SET keywords = json_array(title, category),
    tags = json_array(category);
