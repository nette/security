<?php declare(strict_types=1);

/**
 * Test: Nette\Security\SimpleIdentity.
 */

use Nette\Security\SimpleIdentity;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


enum Role: string
{
	case Admin = 'admin';
	case Editor = 'editor';
}


enum Level: int
{
	case High = 1;
}


test('', function () {
	$id = new SimpleIdentity(12, 'admin', ['name' => 'John']);

	Assert::same(12, $id->getId());
	Assert::same(12, $id->id);
	Assert::same(['admin'], $id->getRoles());
	Assert::same(['admin'], $id->roles);
	Assert::same(['name' => 'John'], $id->getData());
	Assert::same(['name' => 'John'], $id->data);
	Assert::same('John', $id->name);
});


test('', function () {
	$id = new SimpleIdentity('12');
	Assert::same(12, $id->getId());


	$id = new SimpleIdentity('12345678901234567890');
	Assert::same('12345678901234567890', $id->getId());
});


test('roles are names or cases of an enum, kept as names', function () {
	Assert::same(['admin'], new SimpleIdentity(1, Role::Admin)->getRoles());
	Assert::same(['admin', 'editor'], new SimpleIdentity(1, [Role::Admin, 'editor'])->getRoles());
	Assert::same(['editor'], new SimpleIdentity(1)->setRoles([Role::Editor])->getRoles());
	Assert::same([], new SimpleIdentity(1)->getRoles());
});


test('an empty role is left out', function () {
	Assert::same([], new SimpleIdentity(1, '')->getRoles());
	Assert::same([], new SimpleIdentity(1, explode(',', ''))->getRoles());
	Assert::same(['admin', 'editor'], new SimpleIdentity(1, explode(' ', 'admin  editor'))->getRoles());
	Assert::same(['0'], new SimpleIdentity(1, '0')->getRoles());
});


test('neither a case of an integer-backed enum nor an object is a role', function () {
	Assert::exception(
		fn() => new SimpleIdentity(1, Level::High),
		Nette\InvalidArgumentException::class,
		'Role must be a name or a case of a string-backed enum, Level given.',
	);
	Assert::exception(
		fn() => new SimpleIdentity(1, ['admin', new stdClass]),
		Nette\InvalidArgumentException::class,
		'Role must be a name or a case of a string-backed enum, stdClass given.',
	);
});


test('reading an undeclared data key throws and does not pollute data', function () {
	$id = new SimpleIdentity(12, 'admin', ['name' => 'John', 'note' => null]);
	Assert::null($id->note); // existing null value is readable

	Assert::exception(
		fn() => $id->undeclared,
		Nette\MemberAccessException::class,
		"Identity has no data 'undeclared'.",
	);
	Assert::exception(
		fn() => $id->nme,
		Nette\MemberAccessException::class,
		"Identity has no data 'nme', did you mean 'name'?",
	);
	Assert::same(['name' => 'John', 'note' => null], $id->getData());
});
