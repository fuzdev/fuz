-- One normalized description of a database's schema, a line per object, for
-- comparing two databases, or one with a committed copy
-- (`assert_schema_description` in `schema_description.rs`). This file is the
-- one definition of what either comparison sees.
--
-- It covers the `public` schema: tables (persistence, row security, storage
-- options, replica identity, inheritance parents in order, partition key and
-- bound) and their columns (type, nullability, default, collation, identity,
-- generation), constraints as `pg_get_constraintdef` renders them, NOT NULL
-- keyed by its column, indexes of tables and materialized views as
-- `pg_get_indexdef` renders them with their validity, sequences' definitions,
-- enum labels in declared order, domains, standalone composite and range types,
-- views and materialized views with their options, functions, aggregates,
-- non-internal triggers of tables and views, rules, row-level security
-- policies. Beyond `public`: the name of every non-system schema, the
-- extensions, the database's own locale, and the migration tracker's rows
-- (namespace, sequence, name). Objects an extension owns are left out, since
-- the extension's line stands for them.
--
-- Left out because they vary without the schema differing: a column's
-- position (a column added by `ALTER TABLE` lands last), the name Postgres
-- gave a NOT NULL constraint (it keeps the old one across a column rename), a
-- sequence's current value, whether a materialized view is populated, and two
-- of the tracker's columns: `applied_at`, and `checksum`, which a row applied
-- before the tracker had the column lacks, and which is set by hand once an
-- edited migration is accepted. Left out as not schema the app's queries read:
-- owners, a view column's default, privileges, comments, tablespaces, access
-- methods, per-column storage, compression and statistics targets, extended
-- statistics, which index a replica identity or `CLUSTER` names, and whether a
-- child's column or constraint is its own or inherited. Left out as kinds no
-- server here makes: foreign tables, operators, casts, text search objects,
-- collations created in the database, event triggers, publications; and every
-- object outside `public` but its schema's name. Every list is ordered under
-- the "C" collation, so two databases with different collations list identical
-- schemas identically.
--
-- On a database restored from a dump, index validity is moot: `pg_dump` leaves
-- an invalid index out, so the restore rebuilds only the valid ones and an
-- index a failed `CREATE INDEX CONCURRENTLY` left in the source database shows
-- here as missing, if at all. Check `pg_index.indisvalid` there.
--
-- One plain SQL statement with no psql command and no parameter, so any client
-- runs it: `psql -X -At -v ON_ERROR_STOP=1 -f`, or one query from a driver. It
-- only reads, and answers one text column, `line`, a line a row, in order. The
-- first line, `database …`, is the environment's and not the schema's: a
-- committed copy leaves it out. Definitions are printed as the server's own
-- major version renders them, so only databases on one major compare, and a
-- `timestamptz` constant in the session's time zone, so a caller sets UTC.

WITH public_relation AS (
	-- `public`'s tables and views, less any an extension owns
	SELECT c.oid, c.relname, c.relkind, c.relpersistence, c.relrowsecurity,
		c.relforcerowsecurity, c.reloptions, c.relreplident
	FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
	WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm')
		AND NOT EXISTS (SELECT FROM pg_depend d
			WHERE d.deptype = 'e' AND d.classid = 'pg_class'::regclass AND d.objid = c.oid)
),
public_table AS (
	SELECT * FROM public_relation WHERE relkind IN ('r', 'p')
),
-- a section a kind of object, in the order printed; `a`, `b` and `n` order its lines
described (section, a, b, n, line) AS (
SELECT 1, '', '', 0,
		format('database collate=%s ctype=%s provider=%s encoding=%s',
		datcollate, datctype, datlocprovider, pg_encoding_to_char(encoding))
	FROM pg_database WHERE datname = current_database()

UNION ALL

SELECT 2, nspname::text, '', 0,
		format('schema %s', nspname)
	FROM pg_namespace
	WHERE nspname NOT LIKE 'pg\_%' AND nspname <> 'information_schema'

UNION ALL

SELECT 3, e.extname::text, '', 0,
		format('extension %s version=%s schema=%s', e.extname, e.extversion, n.nspname)
	FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace

UNION ALL

SELECT 4, t.typname::text, '', 0,
		format('enum %s labels=%s', t.typname,
		(SELECT string_agg(quote_literal(e.enumlabel), ',' ORDER BY e.enumsortorder)
			FROM pg_enum e WHERE e.enumtypid = t.oid))
	FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
	WHERE n.nspname = 'public' AND t.typtype = 'e'
		AND NOT EXISTS (SELECT FROM pg_depend d
			WHERE d.deptype = 'e' AND d.classid = 'pg_type'::regclass AND d.objid = t.oid)

UNION ALL

SELECT 5, t.typname::text, '', 0,
		format('domain %s type=%s not_null=%s default=%s collation=%s checks=%s', t.typname,
		format_type(t.typbasetype, t.typtypmod), t.typnotnull, t.typdefault,
		(SELECT c.collname FROM pg_collation c WHERE c.oid = t.typcollation),
		(SELECT string_agg(pg_get_constraintdef(c.oid), ' AND ' ORDER BY c.conname COLLATE "C")
			FROM pg_constraint c WHERE c.contypid = t.oid))
	FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
	WHERE n.nspname = 'public' AND t.typtype = 'd'
		AND NOT EXISTS (SELECT FROM pg_depend d
			WHERE d.deptype = 'e' AND d.classid = 'pg_type'::regclass AND d.objid = t.oid)

UNION ALL

-- a composite's attributes keep their order: it is the type's shape
SELECT 6, t.typname::text, '', 0,
		format('composite %s attributes=%s', t.typname,
		(SELECT string_agg(format('%s %s collation=%s', a.attname,
				format_type(a.atttypid, a.atttypmod), coll.collname), ', '
				ORDER BY a.attnum)
			FROM pg_attribute a LEFT JOIN pg_collation coll ON coll.oid = a.attcollation
			WHERE a.attrelid = t.typrelid AND a.attnum > 0 AND NOT a.attisdropped))
	FROM pg_type t
	JOIN pg_namespace n ON n.oid = t.typnamespace
	JOIN pg_class c ON c.oid = t.typrelid
	WHERE n.nspname = 'public' AND t.typtype = 'c' AND c.relkind = 'c'
		AND NOT EXISTS (SELECT FROM pg_depend d
			WHERE d.deptype = 'e' AND d.classid = 'pg_type'::regclass AND d.objid = t.oid)

UNION ALL

SELECT 7, t.typname::text, '', 0,
		format('range %s subtype=%s collation=%s opclass=%s canonical=%s subdiff=%s', t.typname,
		format_type(r.rngsubtype, NULL),
		(SELECT c.collname FROM pg_collation c WHERE c.oid = r.rngcollation),
		(SELECT o.opcname FROM pg_opclass o WHERE o.oid = r.rngsubopc),
		r.rngcanonical, r.rngsubdiff)
	FROM pg_type t
	JOIN pg_namespace n ON n.oid = t.typnamespace
	JOIN pg_range r ON r.rngtypid = t.oid
	WHERE n.nspname = 'public' AND t.typtype = 'r'
		AND NOT EXISTS (SELECT FROM pg_depend d
			WHERE d.deptype = 'e' AND d.classid = 'pg_type'::regclass AND d.objid = t.oid)

UNION ALL

SELECT 8, relname::text, '', 0,
		format('table %s kind=%s persistence=%s row_security=%s force_row_security=%s options=%s replica_identity=%s parents=%s partition_key=%s bound=%s',
		relname, relkind, relpersistence, relrowsecurity, relforcerowsecurity,
		(SELECT string_agg(o, ',' ORDER BY o COLLATE "C") FROM unnest(reloptions) o),
		relreplident,
		(SELECT string_agg(i.inhparent::regclass::text, ',' ORDER BY i.inhseqno)
			FROM pg_inherits i WHERE i.inhrelid = t.oid),
		pg_get_partkeydef(t.oid),
		(SELECT pg_get_expr(c.relpartbound, c.oid) FROM pg_class c WHERE c.oid = t.oid))
	FROM public_table t

UNION ALL

SELECT 9, t.relname::text, a.attname::text, 0,
		format('column %s.%s type=%s not_null=%s default=%s collation=%s identity=%s generated=%s',
		t.relname, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull,
		pg_get_expr(d.adbin, d.adrelid), coll.collname, a.attidentity, a.attgenerated)
	FROM public_table t
	JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped
	LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
	LEFT JOIN pg_collation coll ON coll.oid = a.attcollation

UNION ALL

SELECT 10, t.relname::text, c.conname::text, 0,
		format('constraint %s.%s type=%s validated=%s deferrable=%s deferred=%s %s',
		t.relname, c.conname, c.contype, c.convalidated, c.condeferrable, c.condeferred,
		pg_get_constraintdef(c.oid))
	FROM public_table t JOIN pg_constraint c ON c.conrelid = t.oid
	WHERE c.contype <> 'n'

UNION ALL

-- NOT NULL by column, not by name: Postgres names the constraint once and keeps
-- the name when the column is renamed
SELECT 11, t.relname::text, a.attname::text, 0,
		format('not_null %s.%s validated=%s inherit=%s',
		t.relname, a.attname, c.convalidated, NOT c.connoinherit)
	FROM public_table t
	JOIN pg_constraint c ON c.conrelid = t.oid AND c.contype = 'n'
	JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = c.conkey[1]

UNION ALL

SELECT 12, t.relname::text, i.relname::text, 0,
		format('index %s.%s valid=%s ready=%s %s',
		t.relname, i.relname, x.indisvalid, x.indisready, pg_get_indexdef(x.indexrelid))
	FROM public_relation t
	JOIN pg_index x ON x.indrelid = t.oid
	JOIN pg_class i ON i.oid = x.indexrelid

UNION ALL

SELECT 13, c.relname::text, '', 0,
		format('sequence %s type=%s start=%s increment=%s min=%s max=%s cache=%s cycle=%s owned_by=%s',
		c.relname, format_type(s.seqtypid, NULL), s.seqstart, s.seqincrement, s.seqmin,
		s.seqmax, s.seqcache, s.seqcycle,
		(SELECT format('%s.%s', d.refobjid::regclass, a.attname)
			FROM pg_depend d
			JOIN pg_attribute a ON a.attrelid = d.refobjid AND a.attnum = d.refobjsubid
			WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
				AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')))
	FROM pg_sequence s
	JOIN pg_class c ON c.oid = s.seqrelid
	JOIN pg_namespace n ON n.oid = c.relnamespace
	WHERE n.nspname = 'public'
		AND NOT EXISTS (SELECT FROM pg_depend d
			WHERE d.deptype = 'e' AND d.classid = 'pg_class'::regclass AND d.objid = c.oid)

UNION ALL

SELECT 14, t.relname::text, g.tgname::text, 0,
		format('trigger %s.%s enabled=%s %s',
		t.relname, g.tgname, g.tgenabled, pg_get_triggerdef(g.oid))
	FROM public_relation t JOIN pg_trigger g ON g.tgrelid = t.oid
	WHERE NOT g.tgisinternal

UNION ALL

SELECT 15, r.tablename::text, r.rulename::text, 0,
		format('rule %s.%s %s', r.tablename, r.rulename, regexp_replace(r.definition, '\s+', ' ', 'g'))
	FROM pg_rules r WHERE r.schemaname = 'public'

UNION ALL

SELECT 16, p.tablename::text, p.policyname::text, 0,
		format('policy %s.%s command=%s permissive=%s roles=%s using=%s check=%s',
		p.tablename, p.policyname, p.cmd, p.permissive, p.roles, p.qual, p.with_check)
	FROM pg_policies p WHERE p.schemaname = 'public'

UNION ALL

SELECT 17, relname::text, '', 0,
		format('view %s kind=%s options=%s %s', relname, relkind,
		(SELECT string_agg(o, ',' ORDER BY o COLLATE "C") FROM unnest(reloptions) o),
		regexp_replace(pg_get_viewdef(oid), '\s+', ' ', 'g'))
	FROM public_relation WHERE relkind IN ('v', 'm')

UNION ALL

SELECT 18, p.oid::regprocedure::text, '', 0,
		format('function %s %s', p.oid::regprocedure,
		regexp_replace(pg_get_functiondef(p.oid), '\s+', ' ', 'g'))
	FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
	WHERE n.nspname = 'public' AND p.prokind IN ('f', 'p', 'w')
		AND NOT EXISTS (SELECT FROM pg_depend d
			WHERE d.deptype = 'e' AND d.classid = 'pg_proc'::regclass AND d.objid = p.oid)

UNION ALL

SELECT 19, p.oid::regprocedure::text, '', 0,
		format('aggregate %s transition=%s state=%s final=%s combine=%s initial=%s sort=%s',
		p.oid::regprocedure, a.aggtransfn::regprocedure, format_type(a.aggtranstype, NULL),
		nullif(a.aggfinalfn, 0)::regprocedure, nullif(a.aggcombinefn, 0)::regprocedure,
		a.agginitval, nullif(a.aggsortop, 0)::regoperator)
	FROM pg_proc p
	JOIN pg_namespace n ON n.oid = p.pronamespace
	JOIN pg_aggregate a ON a.aggfnoid = p.oid
	WHERE n.nspname = 'public' AND p.prokind = 'a'
		AND NOT EXISTS (SELECT FROM pg_depend d
			WHERE d.deptype = 'e' AND d.classid = 'pg_proc'::regclass AND d.objid = p.oid)

UNION ALL

-- the tracker's rows, when there is a tracker. A name in FROM must exist when the
-- statement is parsed, so the select is text, run only when the table is there
SELECT 20, m.namespace, '', m.sequence, format('migration %s %s %s', m.namespace, m.sequence, m.name)
	FROM xmltable('/table/row'
		PASSING CASE WHEN to_regclass('public.schema_version') IS NOT NULL THEN
			query_to_xml('SELECT namespace, sequence, name FROM public.schema_version',
				false, false, '')
		END
		COLUMNS namespace text PATH 'namespace', sequence int PATH 'sequence', name text PATH 'name') m
)
SELECT line FROM described ORDER BY section, a COLLATE "C", b COLLATE "C", n;
