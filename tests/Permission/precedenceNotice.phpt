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
