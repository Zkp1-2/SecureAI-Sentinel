CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE IF NOT EXISTS sentinel_vectors (
    corpus text NOT NULL,
    position_id integer NOT NULL CHECK (position_id >= 0),
    embedding vector(768) NOT NULL,
    PRIMARY KEY (corpus, position_id)
);
