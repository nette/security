<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Bridges\SecurityDI;

use Nette;
use Nette\Schema\Expect;
use Tracy;
use function count, is_array;


/**
 * Security extension for Nette DI.
 * @property object{
 *     debugger: bool|null,
 *     users: array<string, string|array{password: string, roles?: string|list<string>, data?: array<string, mixed>}>,
 *     roles: array<string, string|list<string>|null>,
 *     resources: array<string, string|null>,
 *     rules: object{allow: list<string|list<string|list<string>|null>>, deny: list<string|list<string|list<string>|null>>},
 *     authentication: object{
 *         storage: 'session'|'cookie'|'memory',
 *         expiration: string|null,
 *         persistIdentity: false,
 *         cookieName: string|null,
 *         cookieDomain: string|null,
 *         cookieSamesite: 'Lax'|'Strict'|'None'|null,
 *     },
 * } $config
 */
class SecurityExtension extends Nette\DI\CompilerExtension
{
	/** @var array<string, Nette\DI\Definitions\Definition>  those the user asks */
	private array $voters = [];


	public function __construct(
		private readonly bool $debugMode = false,
	) {
	}


	public function getConfigSchema(): Nette\Schema\Schema
	{
		$rule = Expect::anyOf(
			Expect::string(),
			Expect::listOf(Expect::anyOf(Expect::string(), Expect::array()->min(1), null))->min(1)->max(3),
		);
		return Expect::structure([
			'debugger' => Expect::bool(),
			'users' => Expect::arrayOf(
				Expect::anyOf(
					Expect::string()->dynamic(), // user => password (plain or hash)
					Expect::structure([ // user => password + roles + data
						'password' => Expect::string()->dynamic(),
						'roles' => Expect::anyOf(Expect::string(), Expect::listOf('string')),
						'data' => Expect::array(),
					])->castTo('array'),
				),
			),
			'roles' => Expect::arrayOf('string|array|null'), // role => parent(s)
			'resources' => Expect::arrayOf('string|null'), // resource => parent
			'rules' => Expect::structure([ // [role(s), resource(s), privilege(s)] or just role(s)
				'allow' => Expect::listOf($rule),
				'deny' => Expect::listOf($rule),
			]),
			'authentication' => Expect::structure([
				'storage' => Expect::anyOf('session', 'cookie', 'memory')->default('session'),
				'expiration' => Expect::string()->dynamic(),
				'persistIdentity' => Expect::bool(false)->assert(
					fn(bool $value) => !$value,
					'can only be false, see https://doc.nette.org/en/security/upgrading',
				),
				'cookieName' => Expect::string(),
				'cookieDomain' => Expect::string(),
				'cookieSamesite' => Expect::anyOf('Lax', 'Strict', 'None'),
			]),
		]);
	}


	public function loadConfiguration(): void
	{
		$config = $this->config;
		$builder = $this->getContainerBuilder();

		$builder->addDefinition($this->prefix('passwords'))
			->setFactory(Nette\Security\Passwords::class);

		$auth = $config->authentication;
		$storage = $builder->addDefinition($this->prefix('userStorage'))
			->setType(Nette\Security\UserStorage::class)
			->setFactory([
				'session' => Nette\Bridges\SecurityHttp\SessionStorage::class,
				'cookie' => Nette\Bridges\SecurityHttp\CookieStorage::class,
				'memory' => Nette\Security\MemoryStorage::class,
			][$auth->storage]);

		if ($auth->storage === 'cookie') {
			$cookieDomain = $auth->cookieDomain === 'domain'
				? $builder::literal('$this->getByType(Nette\Http\IRequest::class)->getUrl()->getDomain(2)')
				: $auth->cookieDomain;

			$storage->addSetup('setCookieParameters', [$auth->cookieName, $cookieDomain, $auth->cookieSamesite]);
		}

		$user = $builder->addDefinition($this->prefix('user'))
			->setFactory(Nette\Security\User::class);

		if ($auth->expiration) {
			$user->addSetup('setExpiration', [$auth->expiration]);
		}

		if ($config->users) {
			$usersList = $usersRoles = $usersData = [];
			foreach ($config->users as $username => $data) {
				$data = is_array($data) ? $data : ['password' => $data];
				$usersList[$username] = $data['password'];
				$usersRoles[$username] = $data['roles'] ?? null;
				$usersData[$username] = $data['data'] ?? [];
			}

			$builder->addDefinition($this->prefix('authenticator'))
				->setType(Nette\Security\Authenticator::class)
				->setFactory(Nette\Security\SimpleAuthenticator::class, [$usersList, $usersRoles, $usersData]);
		}

		if ($config->roles || $config->resources || $config->rules->allow || $config->rules->deny) {
			$authorizator = $builder->addDefinition($this->prefix('authorizator'))
				->setFactory(Nette\Security\Permission::class);

			foreach ($config->roles as $role => $parents) {
				$authorizator->addSetup('addRole', [(string) $role, $parents]);
			}

			foreach ($config->resources as $resource => $parents) {
				$authorizator->addSetup('addResource', [(string) $resource, $parents]);
			}

			foreach (['allow', 'deny'] as $type) {
				foreach ($config->rules->$type as $rule) {
					$authorizator->addSetup($type, array_pad(is_array($rule) ? $rule : [$rule], 3, null));
				}
			}
		}
	}


	public function beforeCompile(): void
	{
		$builder = $this->getContainerBuilder();
		$user = $builder->getDefinition($this->prefix('user'));
		assert($user instanceof Nette\DI\Definitions\ServiceDefinition);

		$authorizators = array_filter($builder->findByType(Nette\Security\Authorizator::class), self::isAutowiredAsAuthorizator(...));
		$this->voters = $this->findVoters();
		$setup = $user->getSetup(); // comes after the voters, as setAuthorizator() in it replaces the ACL
		$user->setSetup([]);
		foreach ($this->voters as $name => $voter) {
			if ($voter instanceof Nette\DI\Definitions\ServiceDefinition) {
				self::makeLazy($voter); // created on the first vote, so it may depend on the User
			}

			$user->addSetup('addVoter', [new Nette\DI\Definitions\Reference($name)]);
		}

		// a role-based authorizator of the application, until it becomes a voter
		$legacy = array_diff_key($authorizators, $this->voters);
		if ($legacy && count($authorizators) > 1) {
			throw new Nette\DI\InvalidConfigurationException('Multiple services implement Nette\Security\Authorizator: ' . implode(', ', array_keys($authorizators)) . '. Turn them into voters.');
		} elseif ($legacy) {
			$name = array_key_first($legacy);
			trigger_error(
				"Service '$name' ({$legacy[$name]->getType()}) implements Nette\\Security\\Authorizator, turn it into a voter implementing Nette\\Security\\Voter.",
				E_USER_DEPRECATED,
			);
			$user->addSetup('setAuthorizator', [new Nette\DI\Definitions\Reference($name)]);
		}

		$user->setSetup([...$user->getSetup(), ...$setup]);

		if (
			$this->debugMode
			&& ($this->config->debugger ?? $builder->getByType(Tracy\Bar::class))
		) {
			$user->addSetup('@Tracy\Bar::addPanel', [
				new Nette\DI\Definitions\Statement(Nette\Bridges\SecurityTracy\UserPanel::class),
			]);
		}
	}


	public function afterCompile(Nette\PhpGenerator\ClassType $class): void
	{
		foreach (array_diff_key($this->findVoters(), $this->voters) as $name => $voter) {
			throw new Nette\InvalidStateException(
				"Voter '$name' ({$voter->getType()}) was registered after the voters had been collected for the user. Its extension must register it in loadConfiguration().",
			);
		}
	}


	/**
	 * Finds the services deciding on authorization, except for an ACL the application uses on its own.
	 * @return array<string, Nette\DI\Definitions\Definition>
	 */
	private function findVoters(): array
	{
		return array_filter(
			$this->getContainerBuilder()->findByType(Nette\Security\Voter::class),
			fn(Nette\DI\Definitions\Definition $voter): bool => self::isAutowiredAsAuthorizator($voter)
				|| !is_a((string) $voter->getType(), Nette\Security\Permission::class, allow_string: true),
		);
	}


	private static function isAutowiredAsAuthorizator(Nette\DI\Definitions\Definition $definition): bool
	{
		$autowired = $definition->getAutowired();
		return is_array($autowired)
			? in_array(Nette\Security\Authorizator::class, $autowired, true)
			: $autowired;
	}


	/** Makes the service lazy unless its configuration decides; nette/di 4 sets it through methods, 3.2 through a property. */
	private static function makeLazy(Nette\DI\Definitions\ServiceDefinition $definition): void
	{
		if (method_exists($definition, 'isLazy')) {
			if ($definition->isLazy() === null) {
				$definition->lazy();
			}
		} else {
			$definition->lazy ??= true;
		}
	}
}
