<?php declare(strict_types=1);

/**
 * Test: Nette\Security\User authorization.
 */

use Nette\Security\{IIdentity, SimpleIdentity};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


// Setup environment
$_COOKIE = [];
ob_start();


class Authenticator implements Nette\Security\Authenticator
{
	public function authenticate(string $username, string $password): IIdentity
	{
		if ($username !== 'john') {
			throw new Nette\Security\AuthenticationException('Unknown user', self::IdentityNotFound);

		} elseif ($password !== 'xxx') {
			throw new Nette\Security\AuthenticationException('Password not match', self::InvalidCredential);

		} else {
			return new SimpleIdentity('John Doe', ['admin', 'tester']);
		}
	}
}


class Authorizator implements Nette\Security\Authorizator
{
	public function isAllowed($role = self::All, $resource = self::All, $privilege = self::All): bool
	{
		return $role === 'admin' && !str_contains($resource, 'jany');
	}
}

class TesterIdentity implements IIdentity
{
	public function __construct(
		private array $roles,
	) {
	}


	public function getId(): int
	{
		return 1;
	}


	public function getRoles(): array
	{
		return $this->roles;
	}


	public function getData(): array
	{
		return [];
	}
}

enum TesterRole: string
{
	case Admin = 'admin';
	case Tester = 'tester';
}

$user = new Nette\Security\User(new Nette\Security\MemoryStorage);

// guest
Assert::false($user->isLoggedIn());


Assert::same(['guest'], $user->getRoles());
Assert::false($user->isInRole('admin'));
Assert::false($user->isInRole('tester'));
Assert::true($user->isInRole('guest'));


// authenticated
$handler = new Authenticator;
$user->setAuthenticator($handler);

// login as john
$user->login('john', 'xxx');

Assert::true($user->isLoggedIn());
Assert::same(['admin', 'tester'], $user->getRoles());
Assert::true($user->isInRole('admin'));
Assert::true($user->isInRole('tester'));
Assert::false($user->isInRole('guest'));


// authorization
Assert::exception(
	fn() => $user->isAllowed('delete_file'),
	Nette\InvalidStateException::class,
	'No voter has been added. Register a service implementing Nette\Security\Voter, or call User::addVoter().',
);

$handler = new Authorizator;
@$user->setAuthorizator($handler); // @ deprecated

Assert::true($user->isAllowed('delete_file'));
Assert::false($user->isAllowed('sleep_with_jany'));


// log out
// logging out...
$user->logout();

Assert::false($user->isAllowed('delete_file'));


// roles as cases of an enum
$user->login(new SimpleIdentity('John Doe', TesterRole::Admin));
Assert::same(['admin'], $user->getRoles());
Assert::true($user->isInRole(TesterRole::Admin));
Assert::true($user->isInRole('admin'));
Assert::false($user->isInRole(TesterRole::Tester));


// an empty role of any identity is left out
$user->login(new TesterIdentity(['admin', '', 'editor']));
Assert::same(['admin', 'editor'], $user->getRoles());


// an identity must return names
$user->login(new TesterIdentity(['editor', TesterRole::Admin]));
Assert::exception(
	fn() => $user->isInRole('admin'),
	Nette\InvalidStateException::class,
	'Roles of TesterIdentity must be names, TesterRole given.',
);
