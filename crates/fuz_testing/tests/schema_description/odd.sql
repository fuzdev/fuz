-- One of each kind of object a description covers, with the names, orders and
-- options a careless query would print wrong. `odd.txt` is its description.
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE SCHEMA other; CREATE TABLE other.x(id int);
CREATE TYPE mood AS ENUM ('b','a','it''s'); CREATE DOMAIN pos AS int DEFAULT 1 NOT NULL CHECK (VALUE>0) CHECK (VALUE<9);
CREATE DOMAIN ctxt AS text COLLATE "C";
CREATE TYPE comp AS (z int, a text COLLATE "C"); CREATE TYPE rng AS RANGE (subtype=float8);
CREATE TABLE "Weird Name" (id bigint GENERATED ALWAYS AS IDENTITY, "a:b" text, g int GENERATED ALWAYS AS (1) STORED, m mood DEFAULT 'a') WITH (fillfactor=70, autovacuum_enabled=false);
CREATE TABLE p (id int PRIMARY KEY, s serial, r rng, t text COLLATE "C" UNIQUE, CONSTRAINT c CHECK (id>0) NOT VALID, FOREIGN KEY (id) REFERENCES p(id) DEFERRABLE INITIALLY DEFERRED) ;
CREATE TABLE part (id int, k int) PARTITION BY LIST (k); CREATE TABLE part_1 PARTITION OF part FOR VALUES IN (1);
CREATE UNLOGGED TABLE a_b(id int); CREATE TABLE "A" (id int); CREATE TABLE "é" (id int);
CREATE INDEX p_trgm ON p USING gin (t gin_trgm_ops) WHERE id>1; CREATE INDEX p_expr ON p (lower(t) DESC);
CREATE VIEW v AS SELECT id,
  t FROM p WHERE t LIKE '%x\s%'; CREATE MATERIALIZED VIEW mv AS SELECT count(*) c FROM p;
CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
  RETURN NEW; END $$ ; 
CREATE FUNCTION f(a int, b text DEFAULT 'q') RETURNS int LANGUAGE sql AS 'select $1';
CREATE PROCEDURE pr(a mood) LANGUAGE sql AS 'select 1';
CREATE AGGREGATE agg(int) (sfunc=int4pl, stype=int, initcond='0');
CREATE TRIGGER trg BEFORE INSERT ON p FOR EACH ROW EXECUTE FUNCTION f();
CREATE RULE ru AS ON DELETE TO a_b DO INSTEAD NOTHING;
ALTER TABLE p ENABLE ROW LEVEL SECURITY; CREATE POLICY pol ON p FOR SELECT TO public USING (id>1);
CREATE SEQUENCE sq AS smallint INCREMENT 3 CYCLE;
-- inheritance, its parents out of alphabetical order
CREATE TABLE child () INHERITS (a_b, "A");
-- a view's options and trigger, a materialized view's index
CREATE VIEW opts WITH (security_invoker=true, check_option=local) AS SELECT id FROM "A" WHERE id > 0;
CREATE TRIGGER opts_trg INSTEAD OF INSERT ON opts FOR EACH ROW EXECUTE FUNCTION f();
CREATE UNIQUE INDEX mv_c ON mv (c);
-- not yet validated: `NOT VALID` in `CREATE TABLE`, as on `p.c`, is ignored
ALTER TABLE p ADD CONSTRAINT not_validated CHECK (id < 100) NOT VALID;
-- a dropped column and attribute, which the catalogs keep
ALTER TABLE a_b ADD COLUMN gone int; ALTER TABLE a_b DROP COLUMN gone;
ALTER TYPE comp ADD ATTRIBUTE gone int; ALTER TYPE comp DROP ATTRIBUTE gone;
CREATE TABLE no_inherit (id int NOT NULL NO INHERIT);
-- invalid until every partition has one attached
CREATE INDEX part_k ON ONLY part (k);
-- a tracker whose rows arrive out of order, past sequence 9
CREATE TABLE schema_version (namespace text, name text, sequence int);
INSERT INTO schema_version VALUES ('b', 'first', 0), ('a', 'eleventh', 10), ('a', 'third', 2), ('a', 'first', 0);
-- a constant that renders in the session's zone, and a session off UTC: the
-- setup's connection is the one the description's checkout reuses
CREATE TABLE zoned (at timestamptz DEFAULT '2026-01-01 00:00:00+00');
SET TIME ZONE 'America/New_York';
