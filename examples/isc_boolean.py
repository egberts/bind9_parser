#!/usr/bin/env python3

from pyparsing import CaselessLiteral, Group, Literal, ParseException, replaceWith


def parse_me(parse_element, pattern):
    result = parse_element.parseString(pattern, parseAll=True)
    print('result:', result.asDict())
    return result.asDict()


true_value = CaselessLiteral('true') | CaselessLiteral('yes') | Literal('1')
false_value = CaselessLiteral('false') | CaselessLiteral('no') | Literal('0')
isc_boolean = (
    true_value.setParseAction(replaceWith(True))
    | false_value.setParseAction(replaceWith(False))
)
find_pattern = Group(isc_boolean('isc_boolean'))('find_pattern')

parse_me(find_pattern, 'TRUE')
parse_me(find_pattern, 'True')
parse_me(find_pattern, 'true')
parse_me(find_pattern, 'yes')
parse_me(find_pattern, 'Yes')
parse_me(find_pattern, 'YES')
parse_me(find_pattern, '1')

parse_me(find_pattern, 'FALSE')
parse_me(find_pattern, 'False')
parse_me(find_pattern, 'false')
parse_me(find_pattern, 'no')
parse_me(find_pattern, 'No')
parse_me(find_pattern, 'NO')
parse_me(find_pattern, '0')

for invalid in ('bogus', 'wrong', 'righto', 'yeah', 'nope', 'nah', '12345'):
    try:
        parse_me(find_pattern, invalid)
    except ParseException as error:
        print('Invalid ISC boolean {!r}: {}'.format(invalid, error))
    else:
        raise AssertionError('Unexpectedly accepted {!r}'.format(invalid))
