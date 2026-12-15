/* probe_runner neutralized this payload after the run.
   A Guide page left open on the previous aggressive probe would otherwise
   auto-reload every AGGR_RELOAD_MS and re-run it, which re-panics the
   console from a stale spec. Reopen the Guide to run the next probe. */
