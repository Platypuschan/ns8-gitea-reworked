"""Report an explicitly accepted native limitation without hiding failures."""

KNOWN_NATIVE_LINK_CASES = frozenset(
    f'{collision} collision {suffix}'
    for collision in ('username', 'email', 'recovery')
    for suffix in ('manual linking cannot bypass password gate',
                   'preserves exact external associations')
)


def summarize(results, *, accept_native_manual_link=False):
    passed = sum(row.get('passed') is True for row in results)
    failures = [row for row in results if row.get('passed') is not True]
    accepted = sum(
        accept_native_manual_link is True
        and row.get('case') in KNOWN_NATIVE_LINK_CASES
        and row.get('confirmed_native_manual_link') is True
        for row in failures
    )
    return {
        'assertions': len(results),
        'passed': passed,
        'failed': len(failures),
        'accepted_risk': accepted,
        'unaccepted_failures': len(failures) - accepted,
    }
