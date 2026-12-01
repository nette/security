<?php declare(strict_types=1);

/**
 * Test: SecurityExtension passes voters to the user
 */

use Nette\Bridges\HttpDI\{HttpExtension, SessionExtension};
use Nette\Bridges\SecurityDI\SecurityExtension;
use Nette\DI;
use Nette\Security\{Authorizator, Permission, Principal, SimpleIdentity, User, Vote, Voter};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


class AdminVoter implements Voter
{
	public function vote(Principal $principal, mixed $resource, string|UnitEnum|null $privilege): Vote
	{
		return Vote::allowIf($principal->isInRole('admin'));
	}
}


class OwnerVoter implements Voter
{
	public static int $created = 0;


	public function __construct(
		private User $user,
	) {
		self::$created++;
	}


	public function vote(Principal $principal, mixed $resource, string|UnitEnum|null $privilege): Vote
	{
		return Vote::allowIf($resource === 'own' && $principal->hasId($this->user->getId()));
	}
}


class LegacyAuthorizator implements Nette\Security\Authorizator
{
	public function isAllowed(?string $role, ?string $resource, ?string $privilege): bool
	{
		return $role === 'editor';
	}
}


class AclFactory
{
	public static function create(): Permission
	{
		$acl = new Permission;
		$acl->addRole('editor');
		$acl->addResource('article');
		$acl->allow('editor', 'article');
		return $acl;
	}
}


/** Nobody may delete, the ACL decides about the rest. */
class RestrictedAuthorizator implements Authorizator
{
	public function __construct(
		private Permission $acl,
	) {
	}


	public function isAllowed(?string $role, ?string $resource, ?string $privilege): bool
	{
		return $privilege !== 'delete' && $this->acl->isAllowed($role, $resource, $privilege);
	}
}


function createContainer(string $neon, string $class): User
{
	$compiler = new DI\Compiler;
	$compiler->addExtension('foo', new HttpExtension);
	$compiler->addExtension('bar', new SessionExtension);
	$compiler->addExtension('security', new SecurityExtension);
	$config = (new DI\Config\Loader)->load(Tester\FileMock::create($neon, 'neon'));
	eval($compiler->addConfig($config)->setClassName($class)->compile());
	$user = (new $class)->getByType(User::class);
	$user->getStorage()->setNamespace($class);
	return $user;
}


test('the ACL and the voter services', function () {
	$user = createContainer(<<<'XX'
		security:
			roles:
				guest:
			resources:
				article:
			rules:
				allow:
					- [guest, article, view]

		services:
			- AdminVoter
			- {factory: AdminVoter, autowired: false}
		XX, 'Container1');

	Assert::true($user->isAllowed('article', 'view'));
	Assert::false($user->isAllowed('article', 'edit'));

	$user->login(new SimpleIdentity(1, ['admin']));
	Assert::true($user->isAllowed('article', 'edit'));
	Assert::true($user->isAllowed(new stdClass));
});


test('a voter is created on the first vote, so it may depend on the user', function () {
	$user = createContainer(<<<'XX'
		services:
			- OwnerVoter
		XX, 'Container4');

	Assert::same(0, OwnerVoter::$created);
	$user->login(new SimpleIdentity(1));
	Assert::true($user->isAllowed('own'));
	Assert::same(1, OwnerVoter::$created);
});


test('the role-based authorizator of the application', function () {
	$neon = <<<'XX'
		services:
			legacy: LegacyAuthorizator
		XX;
	Assert::error(
		function () use ($neon, &$user) {
			$user = createContainer($neon, 'Container2');
		},
		[
			[
				E_USER_DEPRECATED,
				"Service 'legacy' (LegacyAuthorizator) implements Nette\\Security\\Authorizator, turn it into a voter implementing Nette\\Security\\Voter.",
			],
			[
				E_USER_DEPRECATED,
				'Method Nette\Security\User::setAuthorizator() is deprecated since 4.0, implement Nette\Security\Voter and add it with User::addVoter()',
			],
		],
	);

	Assert::false($user->isAllowed('article'));

	$user->login(new SimpleIdentity(1, ['editor']));
	Assert::true($user->isAllowed('article'));
});


test('multiple role-based authorizators', function () {
	Assert::exception(
		fn() => createContainer(<<<'XX'
			services:
				a: LegacyAuthorizator
				b: LegacyAuthorizator
			XX, 'Container3'),
		DI\InvalidConfigurationException::class,
		'Multiple services implement Nette\Security\Authorizator: a, b. Turn them into voters.',
	);
});


test('an ACL that is not autowired as the authorizator does not vote', function () {
	foreach (['false', 'self', Permission::class] as $i => $autowired) {
		$neon = <<<XX
			services:
				acl: {factory: AclFactory::create, autowired: $autowired}
				- RestrictedAuthorizator(@acl)
			XX;
		$user = @createContainer($neon, 'Container5' . $i); // @ an authorizator is deprecated

		$user->login(new SimpleIdentity(1, ['editor']));
		Assert::true($user->isAllowed('article', 'view'));
		Assert::false($user->isAllowed('article', 'delete'));
	}
});


test('the authorizator of the application next to the ACL', function () {
	Assert::exception(
		fn() => createContainer(<<<'XX'
			services:
				acl: AclFactory::create
				legacy: LegacyAuthorizator
			XX, 'Container6'),
		DI\InvalidConfigurationException::class,
		'Multiple services implement Nette\Security\Authorizator: acl, legacy. Turn them into voters.',
	);
});


test('the authorizator set in the configuration of the user replaces the ACL', function () {
	$neon = <<<'XX'
		services:
			acl: AclFactory::create
			security.user:
				setup:
					- setAuthorizator(RestrictedAuthorizator(@acl))
		XX;
	$user = @createContainer($neon, 'Container7'); // @ an authorizator is deprecated

	$user->login(new SimpleIdentity(1, ['editor']));
	Assert::true($user->isAllowed('article', 'view'));
	Assert::false($user->isAllowed('article', 'delete'));
});


test('a voter registered too late to be asked is refused', function () {
	$compiler = new DI\Compiler;
	$compiler->addExtension('foo', new HttpExtension);
	$compiler->addExtension('bar', new SessionExtension);
	$compiler->addExtension('security', new SecurityExtension);
	$compiler->addExtension('late', new class extends DI\CompilerExtension {
		public function beforeCompile(): void
		{
			$this->getContainerBuilder()->addDefinition('late')->setCreator(AdminVoter::class);
		}
	});
	Assert::exception(
		fn() => $compiler->setClassName('Container8')->compile(),
		Nette\InvalidStateException::class,
		"Voter 'late' (AdminVoter) was registered after the voters had been collected for the user. %a%",
	);
});
