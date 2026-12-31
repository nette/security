<?php declare(strict_types=1);

/**
 * Test: Nette\Security\Permission A query that nette/security 4.0 answers differently is reported.
 */

use Nette\Security\Permission;
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


function createAcl(): Permission
{
	$acl = new Permission;
	$acl->addRole('guest');
	$acl->addRole('client', 'guest');
	$acl->addRole('admin', 'client');
	$acl->addResource('article');
	$acl->addResource('perex', 'article');
	return $acl;
}


test('an access that will be denied', function () {
	$acl = createAcl();
	$acl->allow('client', 'article', 'add');
	$acl->deny('admin');
	Assert::error(
		fn() => Assert::true($acl->isAllowed('admin', 'article', 'add')),
		E_USER_DEPRECATED,
		"Role 'admin' is allowed 'add' on 'article' by an inherited rule, but nette/security 4.0 will deny it. Add \$acl->deny('admin', 'article', 'add') to deny it now, or \$acl->allow('admin', 'article', 'add') to keep it allowed. See https://doc.nette.org/security/upgrading#toc-acl",
	);
	Assert::true($acl->isAllowed('client', 'article', 'add'));
	Assert::false($acl->isAllowed('admin', 'article', 'edit'));
});


test('an access that will be allowed', function () {
	$acl = createAcl();
	$acl->deny('guest', 'article');
	$acl->allow('admin');
	Assert::error(
		fn() => Assert::false($acl->isAllowed('admin', 'article')),
		E_USER_DEPRECATED,
		"Role 'admin' is denied all privileges on 'article' by an inherited rule, but nette/security 4.0 will allow it. Add \$acl->allow('admin', 'article', null) to allow it now, or \$acl->deny('admin', 'article', null) to keep it denied. See https://doc.nette.org/security/upgrading#toc-acl",
	);
});


test('each query is reported once', function () {
	$acl = createAcl();
	$acl->allow('client', 'article');
	$acl->deny('admin', null, ['add', 'edit']);
	$query = function () use ($acl) {
		$acl->isAllowed('admin', 'article', 'add');
		$acl->isAllowed('admin', 'article', 'edit');
	};
	Assert::error($query, [
		[E_USER_DEPRECATED, "Role 'admin' is allowed 'add' on %a%"],
		[E_USER_DEPRECATED, "Role 'admin' is allowed 'edit' on %a%"],
	]);
	$query();
});


test('either of the advised rules silences it', function () {
	foreach (['allow' => true, 'deny' => false] as $method => $result) {
		$acl = createAcl();
		$acl->allow('client', 'article', 'add');
		$acl->deny('admin');
		$acl->$method('admin', 'article', 'add');
		Assert::same($result, $acl->isAllowed('admin', 'article', 'add'));
	}
});


test('a rule for all roles is not inherited', function () {
	$acl = createAcl();
	$acl->allow('admin');
	$acl->deny(null, 'article');
	Assert::false($acl->isAllowed('admin', 'article', 'view'));
});


test('assertions are not evaluated again without a deny rule or without a parent', function () {
	$count = 0;
	$assertion = function () use (&$count) {
		$count++;
		return true;
	};
	$acl = createAcl();
	$acl->allow('client', 'article', null, $assertion);
	Assert::true($acl->isAllowed('admin', 'article', 'view'));
	Assert::same(1, $count);

	$acl->allow('guest', 'article', null, $assertion);
	$acl->deny('guest', 'perex');
	Assert::true($acl->isAllowed('guest', 'article', 'view'));
	Assert::same(2, $count);
});


test('an exception of an assertion that would not be called otherwise is ignored', function () {
	$acl = createAcl();
	$acl->allow('client', 'article');
	$acl->deny('admin', null, null, fn() => throw new Exception);
	Assert::true($acl->isAllowed('admin', 'article', 'view'));
});


test('all privileges are denied when one of them is', function () {
	$acl = createAcl();
	$acl->allow('client', 'article');
	$acl->allow('admin', null, 'edit');
	$acl->deny(null, 'article', 'edit');
	Assert::error(
		fn() => Assert::true($acl->isAllowed('admin', 'article')),
		E_USER_DEPRECATED,
		"Role 'admin' is allowed all privileges on 'article' by an inherited rule, but nette/security 4.0 will deny it.%a%",
	);
	Assert::true($acl->isAllowed('admin', 'article', 'view'));
});


test('assertion is evaluated once more for the notice, whatever the number of privileges', function () {
	$acl = createAcl();
	$count = 0;
	$acl->allow('admin', 'article', null, function () use (&$count) {
		$count++;
		return true;
	});
	$acl->allow('client', 'article', ['view', 'add', 'edit']);
	$acl->deny('client', 'perex', 'delete');
	Assert::true($acl->isAllowed('admin', 'article'));
	Assert::same(2, $count);
});


test('a role follows one of its parents, so nothing is reported', function () {
	$acl = new Permission;
	$acl->addRole('member');
	$acl->addRole('restricted');
	$acl->addRole('trainee', ['member', 'restricted']);
	$acl->addRole('intern', 'restricted');
	$acl->addRole('helper', ['intern', 'trainee']);
	$acl->addResource('comment');
	$acl->allow('member', 'comment', 'add');
	$acl->deny('restricted', 'comment', 'add');
	Assert::false($acl->isAllowed('trainee', 'comment', 'add'));
	Assert::false($acl->isAllowed('intern', 'comment', 'add'));
	Assert::false($acl->isAllowed('helper', 'comment', 'add'));
});


test('removed roles have no say in the notice', function () {
	$acl = new Permission;
	$acl->addResource('article');
	$acl->addRole('guest');
	$acl->addRole('client');
	$acl->addRole('admin', ['guest', 'client']);
	$acl->deny('client', 'article');
	Assert::false($acl->isAllowed('admin', 'article', 'view'));

	$acl->removeRole('client');
	$acl->addRole('client'); // admin does not inherit from it now
	$acl->allow('guest', 'article');
	$acl->deny('client', 'article');
	Assert::true($acl->isAllowed('admin', 'article', 'view'));

	$acl->removeAllRoles();
	$acl->addRole('guest');
	$acl->addRole('client');
	$acl->addRole('admin', 'client');
	$acl->allow('client', 'article');
	$acl->deny('guest', 'article');
	Assert::true($acl->isAllowed('admin', 'article', 'view'));
});


test('an empty list of privileges', function () {
	$acl = createAcl();
	$message = 'Empty list of privileges means all of them, nette/security 4.0 will throw an exception. Pass null for all privileges, or leave the rule out.';
	Assert::error(fn() => $acl->allow('guest', 'article', []), E_USER_DEPRECATED, $message);
	Assert::true($acl->isAllowed('guest', 'article', 'view'));
	Assert::error(fn() => $acl->removeAllow('guest', 'article', []), E_USER_DEPRECATED, $message);
	Assert::false($acl->isAllowed('guest', 'article', 'view'));
	$acl->allow('guest', 'article');
	Assert::true($acl->isAllowed('guest', 'article', 'view'));
});
