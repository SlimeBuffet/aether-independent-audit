# Root cause

Recorded in the fix report: lint and diff traversed schemas without unwrapping `array.items` / `$ref` recursively, so properties nested inside array items were invisible to field rules and to the breaking-change diff. Severity classification also treated removed response properties as warnings instead of errors.
