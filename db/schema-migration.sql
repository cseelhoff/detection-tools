-- Schema Migration / Maintenance Scripts
-- Originally embedded in collect-snapshots.ps1 (formerly autoruns-psql-1.ps1).
-- These were used during a one-time schema migration and for periodic maintenance.
-- Run manually in psql as needed.

-- ============================================================
-- 1. Create deduplicated autoruns lookup table
-- ============================================================

CREATE TABLE unique_autorunsc_signer_path_cmdline (
    id SERIAL PRIMARY KEY,
    signer VARCHAR(255),
    imagepath VARCHAR(255),
    launchstring VARCHAR(2048),
    short_launchstring VARCHAR(255)
);

INSERT INTO unique_autorunsc_signer_path_cmdline (signer, imagepath, launchstring, short_launchstring)
SELECT
    signer,
    imagepath,
    launchstring,
    SUBSTRING(launchstring FROM 1 FOR 255)::character varying(255) AS short_launchstring
FROM autorunsc
GROUP BY 
    autorunsc.signer, 
    autorunsc.imagepath, 
    autorunsc.launchstring;

-- ============================================================
-- 2. Add unique_autorunsc_id FK column to autorunsc
-- ============================================================

ALTER TABLE autorunsc ADD COLUMN unique_autorunsc_id INT;

UPDATE autorunsc 
SET unique_autorunsc_id = unique_autorunsc_signer_path_cmdline.id
FROM unique_autorunsc_signer_path_cmdline
WHERE 
    unique_autorunsc_signer_path_cmdline.signer = autorunsc.signer
    AND unique_autorunsc_signer_path_cmdline.imagepath = autorunsc.imagepath
    AND unique_autorunsc_signer_path_cmdline.launchstring = autorunsc.launchstring;

-- ============================================================
-- 3. Verify: count autoruns per unique entry
-- ============================================================

SELECT public_autorunsc.unique_autorunsc_id, Count(public_autorunsc.id) AS CountOfid
FROM public_autorunsc
GROUP BY public_autorunsc.unique_autorunsc_id;

-- ============================================================
-- 4. Purge old snapshots and rebuild unique autoruns table
--    Relies on ON DELETE CASCADE (run db/migrate-add-cascade.sql first
--    on legacy databases created before cascade constraints existed).
--    Run inside a transaction for safety.
-- ============================================================

BEGIN;

DO $$ 
BEGIN
    DELETE FROM public.systemsnapshots
    WHERE snapshottime < CURRENT_DATE + INTERVAL '12 hours';

    DELETE FROM public.unique_autorunsc_signer_path_cmdline;
        
    INSERT INTO public.unique_autorunsc_signer_path_cmdline (signer, imagepath, launchstring, short_launchstring)
    SELECT
        signer,
        imagepath,
        launchstring,
        SUBSTRING(launchstring FROM 1 FOR 255)::character varying(255) AS short_launchstring
    FROM public.autorunsc
    GROUP BY 
        public.autorunsc.signer, 
        public.autorunsc.imagepath, 
        public.autorunsc.launchstring;

    UPDATE public.autorunsc 
    SET unique_autorunsc_id = public.unique_autorunsc_signer_path_cmdline.id
    FROM public.unique_autorunsc_signer_path_cmdline
    WHERE 
        public.unique_autorunsc_signer_path_cmdline.signer = public.autorunsc.signer
        AND public.unique_autorunsc_signer_path_cmdline.imagepath = public.autorunsc.imagepath
        AND public.unique_autorunsc_signer_path_cmdline.launchstring = public.autorunsc.launchstring;

EXCEPTION WHEN OTHERS THEN
    -- In case of error, rollback the transaction
    ROLLBACK;
    RAISE;
END $$;

COMMIT;
